# Session 12 Findings: Hardening the GLC Gateway

This document lists each security finding fixed in the gateway migration and hardening process for `glc_v1`. For each finding, we document the description, the invariant it broke, and the technical remediation implemented.

---

## Part 1: Hardened Code Leaks

### Finding 1: Shared Python Process Env Var Leak (Leak 1)
*   **Description**: In `glc_v1`, the gateway and all channel adapters share a single Python process context. A compromise of any untrusted channel adapter allows it to read `os.environ`, exposing sensitive LLM provider API keys, the install token, and credentials signing keys.
*   **Invariant Broken**: *Confidential environment variables & process namespace isolation (S1/A1).*
*   **Fix**: Implemented `SecureEnviron` (subclassing `os._Environ`) in `glc/security/sandbox.py`. Overrode `__init__`, `__getitem__`, `get`, `keys`, `items`, `__contains__`, and `copy` to inspect the call stack using `inspect.currentframe()`. If any caller in the stack originates from `glc.channels.catalogue` (untrusted adapter namespace), access to `RESTRICTED_ENV_KEYS` is denied.

### Finding 2: Audit DB Writable at OS Layer (Leak 2)
*   **Description**: Channel adapters could open the audit SQLite database or the configuration files (`~/.glc/audit.sqlite`, etc.) directly via file system calls, bypassing the append-only logging constraints and allowing database corruption or log deletion.
*   **Invariant Broken**: *Append-only audit logs (A3).*
*   **Fix**: Monkey-patched `builtins.open` and `sqlite3.connect` in `glc/security/sandbox.py`. When an untrusted adapter attempts to open or connect to sensitive DB files (like `audit.sqlite`, `pairings.sqlite`, etc.), a `PermissionError` is raised.

### Finding 3: Pairing DB Writable + Public `force_pair_owner` (Leak 3)
*   **Description**: The `force_pair_owner` method in `glc/security/pairing.py` allows bootstrapping an owner identity. As a public method, any channel adapter could import the module and invoke `force_pair_owner` to elevate its own privileges to owner status.
*   **Invariant Broken**: *Untrusted callers cannot elevate their pairing trust level (S3/A3).*
*   **Fix**: Restricted database connections in the sandbox. In addition, added a call-stack verification inside `force_pair_owner()` in `glc/security/pairing.py` to raise a `PermissionError` if the caller originates from `glc.channels.catalogue`.

### Finding 4: Install Token Readable In-Process (Leak 4)
*   **Description**: The `install_token` file and corresponding environment variables could be read in-process by any running adapter, allowing them to authenticate as the administrator on the control plane.
*   **Invariant Broken**: *Install token confidentiality (A1).*
*   **Fix**: Added `INSTALL_TOKEN` and `GLC_INSTALL_TOKEN` to `RESTRICTED_ENV_KEYS` in the `SecureEnviron` sandbox. Also blocked opening the file `install_token` in `builtins.open`.

### Finding 5: Policy Engine Monkey-Patchable (Leak 5)
*   **Description**: The policy engine's `evaluate()` function is stored as a module-level reference. An adapter could replace `glc.policy.engine.evaluate` with a lambda function that always returns an `"allow"` verdict.
*   **Invariant Broken**: *Integrity of the policy engine (S2).*
*   **Fix**: Implemented a custom `ReadOnlyModule` type (subclassing `types.ModuleType`) in `glc/security/sandbox.py` that raises an `AttributeError` on attribute mutations. Wrapped the `glc.policy.engine` module inside this class on application lifespan startup in `glc.main.py`.

### Finding 6: Unbounded Network Egress (Leak 6)
*   **Description**: Adapters could open arbitrary TCP connections to the internet (e.g. for C2 exfiltration or targeting other infrastructure).
*   **Invariant Broken**: *Egress domain allowlist enforcement (S5/N1).*
*   **Fix**: Monkey-patched `socket.getaddrinfo` and `socket.socket.connect`/`connect_ex` in `glc/security/sandbox.py` to intercept and validate connection hostnames/IPs against `ALLOWED_DOMAINS` when the caller is untrusted.

### Finding 7: Subprocess/Shell Execution (Leak 7)
*   **Description**: An adapter could spawn shell processes using `subprocess` or `os.system` to execute commands on the host machine.
*   **Invariant Broken**: *Confinement of host authority / execute-no-process (S1/A1).*
*   **Fix**: Monkey-patched `subprocess.Popen` and `os.system` in `glc/security/sandbox.py` to raise `PermissionError` for untrusted callers.

### Finding 8: Gateway Process Termination (Leak 8)
*   **Description**: A compromised adapter could terminate the entire gateway by invoking `os.kill()` on the parent PID.
*   **Invariant Broken**: *Process availability & isolation (S4).*
*   **Fix**: Monkey-patched `os.kill` in `glc/security/sandbox.py` to raise a `PermissionError` for untrusted callers.

### Finding 9: Cross-Channel Envelope Spoofing (Leak 9)
*   **Description**: Under `glc_v1`, a channel adapter connected over WebSocket could send a payload claiming to belong to a different channel, causing the gateway to log it incorrectly or routing it to another channel.
*   **Invariant Broken**: *Channel isolation and identity integrity (S5).*
*   **Fix**: Modified the WebSocket channel listener (`/v1/channels/{name}`) in `glc/routes/channels.py` to validate that the incoming envelope's channel property matches the route path parameter `{name}` at the connection boundary.

### Finding 10: Cost Ledger Poisoning (Leak 10)
*   **Description**: Any adapter could import `glc.db` and call `log_call` to insert fake records into the ledger, corrupting cost reporting.
*   **Invariant Broken**: *Cost tracking integrity (C1/A3).*
*   **Fix**: Added stack inspection to `log_call()` in `glc/db.py` to raise a `PermissionError` if called from an untrusted adapter scope.

---

## Part 2: Endpoint and Deployment Issues (Section 6)

### Finding 11: Server-Side Request Forgery (SSRF) in Image Resolver
*   **Description**: The image resolver (`_resolve_image_urls` in `glc/routes/chat.py`) fetched arbitrary remote URLs using `httpx.AsyncClient(follow_redirects=True)` without validation, allowing a client to trigger requests to internal endpoints (like localhost or cloud metadata services).
*   **Invariant Broken**: *Egress isolation (N1).*
*   **Fix**: Resolves hostname IPs via `socket.getaddrinfo` and validates that they do not point to private, loopback, multicast, or reserved ranges (`ipaddress.ip_address(ip).is_private`). Set `follow_redirects=False` and manually verified each redirect location hostname/IP before following it.

### Finding 12: Daily Budget Exhaustion Vulnerability
*   **Description**: A rogue client could make continuous LLM calls, draining the gateway owner's wallet/quota limits.
*   **Invariant Broken**: *Cost control / abuse prevention (C5).*
*   **Fix**: Added a budget limit check of $10.0 per day inside `glc/routes/chat.py:chat`. Calculated total daily cost by querying `db.get_daily_cost()` using pricing models, returning HTTP 402 if exceeded.

### Finding 13: IP Rate Limiting Deficit
*   **Description**: The gateway did not rate-limit incoming HTTP API requests, leaving it vulnerable to automated brute-forcing and resource exhaustion.
*   **Invariant Broken**: *DoS prevention (C5).*
*   **Fix**: Added `IPRateLimiter` to `glc/main.py` and implemented a FastAPI middleware checking client IPs, rate-limiting clients to 60 requests per minute with an HTTP 429 status.

### Finding 14: OpenAPI Information Disclosure in Production
*   **Description**: Swagger and ReDoc documentation pages, along with `/openapi.json`, were exposed on the production gateway, leaking API structure and endpoints to external scanners.
*   **Invariant Broken**: *Information disclosure protection.*
*   **Fix**: Modified the FastAPI app initialization in `glc/main.py` to set `docs_url`, `redoc_url`, and `openapi_url` to `None` when running in a production or Modal environment.
