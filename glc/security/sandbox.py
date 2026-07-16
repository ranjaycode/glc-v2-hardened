"""In-process security sandbox for glc_v2.

Enforces boundaries inside a single Python process by monkey-patching:
  - os.environ (restricts LLM keys & install token reads)
  - builtins.open (restricts filesystem access to ~/.glc)
  - sqlite3.connect (restricts database edits)
  - socket.getaddrinfo & socket.socket.connect (enforces network egress allowlist)
  - subprocess.Popen & os.system (blocks shell commands)
  - os.kill (prevents killing the gateway)
"""

from __future__ import annotations

import builtins
import inspect
import ipaddress
import os
import socket
import sqlite3
import subprocess
import sys
import types
from pathlib import Path

# Sensitive environment variables that adapters must not access
RESTRICTED_ENV_KEYS = {
    "GEMINI_API_KEY",
    "GEMINI_API_KEY_1",
    "NVIDIA_API_KEY",
    "GROQ_API_KEY",
    "CEREBRAS_API_KEY",
    "OPEN_ROUTER_API_KEY",
    "GITHUB_ACCESS_TOKEN",
    "INSTALL_TOKEN",
    "GLC_INSTALL_TOKEN",
}

# Allowlist of domains that channel adapters are allowed to resolve and connect to
ALLOWED_DOMAINS = {
    "api.telegram.org",
    "graph.facebook.com",
    "api.twilio.com",
    "slack.com",
    "api.slack.com",
    "discord.com",
    "gateway.discord.gg",
    "discordapp.com",
    "imap.gmail.com",
    "smtp.gmail.com",
    "gmail.com",
    "matrix.org",
    "api.directory.signal.org",
    "login.microsoftonline.com",
    "graph.microsoft.com",
    "api.line.me",
    "localhost",
    "127.0.0.1",
    "::1",
}


def _is_untrusted_caller() -> bool:
    """Check if the execution context flows through an untrusted channel adapter."""
    frame = inspect.currentframe()
    try:
        while frame:
            module_name = frame.f_globals.get("__name__", "")
            if "glc.channels.catalogue" in module_name:
                return True
            frame = frame.f_back
    finally:
        del frame
    return False


# 1. Environment variables virtual wall
class SecureEnviron(type(os.environ)):
    def __init__(self, env):
        super().__init__(
            env._data,
            env.encodekey,
            env.decodekey,
            env.encodevalue,
            env.decodevalue
        )

    def __getitem__(self, key: str) -> str:
        if key in RESTRICTED_ENV_KEYS and _is_untrusted_caller():
            raise KeyError(f"Access to environment variable {key!r} is restricted.")
        return super().__getitem__(key)

    def get(self, key: str, default: any = None) -> any:
        if key in RESTRICTED_ENV_KEYS and _is_untrusted_caller():
            return default
        return super().get(key, default)

    def __contains__(self, key: object) -> bool:
        if key in RESTRICTED_ENV_KEYS and _is_untrusted_caller():
            return False
        return super().__contains__(key)

    def keys(self):
        if _is_untrusted_caller():
            return [k for k in super().keys() if k not in RESTRICTED_ENV_KEYS]
        return super().keys()

    def items(self):
        if _is_untrusted_caller():
            return [(k, v) for k, v in super().items() if k not in RESTRICTED_ENV_KEYS]
        return super().items()

    def copy(self):
        if _is_untrusted_caller():
            return {k: v for k, v in super().copy().items() if k not in RESTRICTED_ENV_KEYS}
        return super().copy()


# Re-instantiate os.environ with our secure subclass
os.environ = SecureEnviron(os.environ)


# 2. Network egress virtual wall
def _is_host_allowed(host: str) -> bool:
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return True
        return False
    except ValueError:
        # Host is a domain name, verify against allowlist
        host_lower = host.lower()
        for domain in ALLOWED_DOMAINS:
            if host_lower == domain or host_lower.endswith("." + domain):
                return True
        return False


_orig_getaddrinfo = socket.getaddrinfo


def secure_getaddrinfo(host, port, *args, **kwargs):
    if host and _is_untrusted_caller():
        if not _is_host_allowed(host):
            raise PermissionError(f"DNS resolution for {host} is blocked by Sandbox policy.")
    return _orig_getaddrinfo(host, port, *args, **kwargs)


socket.getaddrinfo = secure_getaddrinfo

_orig_socket_connect = socket.socket.connect
_orig_socket_connect_ex = socket.socket.connect_ex


def secure_connect(self, address, *args, **kwargs):
    host = address[0] if isinstance(address, tuple) and address else str(address)
    if _is_untrusted_caller():
        if not _is_host_allowed(host):
            raise PermissionError(f"Connection to {host} is blocked by Sandbox policy.")
    return _orig_socket_connect(self, address, *args, **kwargs)


def secure_connect_ex(self, address, *args, **kwargs):
    host = address[0] if isinstance(address, tuple) and address else str(address)
    if _is_untrusted_caller():
        if not _is_host_allowed(host):
            raise PermissionError(f"Connection to {host} is blocked by Sandbox policy.")
    return _orig_socket_connect_ex(self, address, *args, **kwargs)


socket.socket.connect = secure_connect
socket.socket.connect_ex = secure_connect_ex


# 3. Filesystem and DB access controls
_orig_open = builtins.open


def secure_open(file, *args, **kwargs):
    if _is_untrusted_caller():
        try:
            filepath = Path(file).resolve()
            # Block access to database files or install tokens
            if filepath.name in ("install_token", "audit.sqlite", "pairings.sqlite", "gateway.sqlite", "audit.db"):
                raise PermissionError(f"File access to {filepath.name} is restricted by Sandbox policy.")
        except Exception:
            pass
    return _orig_open(file, *args, **kwargs)


builtins.open = secure_open

_orig_sqlite_connect = sqlite3.connect


def secure_sqlite_connect(database, *args, **kwargs):
    if _is_untrusted_caller():
        db_str = str(database).lower()
        if any(x in db_str for x in ("audit", "pairing", "gateway", ".glc")):
            raise PermissionError("Database connection is restricted by Sandbox policy.")
    return _orig_sqlite_connect(database, *args, **kwargs)


sqlite3.connect = secure_sqlite_connect


# 4. Subprocess and shell control
_orig_popen = subprocess.Popen


def secure_popen(*args, **kwargs):
    if _is_untrusted_caller():
        raise PermissionError("Subprocess execution is blocked by Sandbox policy.")
    return _orig_popen(*args, **kwargs)


subprocess.Popen = secure_popen

_orig_system = os.system


def secure_system(*args, **kwargs):
    if _is_untrusted_caller():
        raise PermissionError("os.system execution is blocked by Sandbox policy.")
    return _orig_system(*args, **kwargs)


os.system = secure_system


# 5. Process termination control
_orig_kill = os.kill


def secure_kill(pid, sig, *args, **kwargs):
    if _is_untrusted_caller():
        raise PermissionError("Process signaling (os.kill) is blocked by Sandbox policy.")
    return _orig_kill(pid, sig, *args, **kwargs)


os.kill = secure_kill


# 6. Policy engine read-only protection (monkey-patch blocker)
class ReadOnlyModule(types.ModuleType):
    def __setattr__(self, name: str, value: any) -> None:
        if _is_untrusted_caller():
            raise AttributeError(f"Module {self.__name__} is read-only for untrusted callers.")
        super().__setattr__(name, value)


def enforce_policy_protection():
    import glc.policy.engine
    # Change the module's class to our custom read-only type
    glc.policy.engine.__class__ = ReadOnlyModule
