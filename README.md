# TokenForge Sentinel

**Zero-Dependency OAuth2 / JWT & Session Cryptographic Observability Workbench**

TokenForge Sentinel is an application security engineering lab and observability workbench built strictly with the **Python 3 standard library** and **vanilla HTML5 / CSS3 / ES6+ JavaScript** (`pip install` / `npm install` count = `0`). It demonstrates real-world OAuth2, JWT, and session-token vulnerabilities—algorithm downgrades (`alg=none`), asymmetric/symmetric key confusion (`RS256` -> HMAC), confused-deputy audience/issuer mismatches, scope escalation, clock-skew boundary drift, key-rotation grace transitions, and `jti` replay attacks—alongside a hardened 9-stage verification pipeline and SQLite-backed failure-mode telemetry.

---

## Architecture

| File | Responsibility |
| :--- | :--- |
| [token_analyzer.py](token_analyzer.py) | Base64URL JWT parser, constant-time HMAC-SHA256 signer/verifier (`hmac.compare_digest`), algorithm allowlist & confusion detector, key-rotation `KeyRing`, pre-auth-safe `ReplayTracker`, and `p50`/`p95`/`p99` failure-mode aggregator. |
| [server.py](server.py) | Thread-safe SQLite store (`tokenforge.db` with WAL mode) for `signing_keys`, `jti_replay_window`, and `audit_logs`; `ThreadingHTTPServer` REST API & path-traversal-safe static file server. |
| [run.py](run.py) | CLI entrypoint (`127.0.0.1:8102`), idempotent realistic telemetry seeder (`--reseed`), and built-in unit + HTTP integration test suite (`--self-test`). |
| [web/index.html](web/index.html) | Security workbench UI: Token Issuer Studio, Strict Verifier & 9-Stage Pipeline, Color-Coded JWT Inspector, Tamper/Replay Attack Triggers, Failure-Mode Analytics, and Audit Log Explorer. |
| [web/css/style.css](web/css/style.css) | Dark high-contrast security workbench stylesheet. |
| [web/js/app.js](web/js/app.js) | Vanilla ES6+ client logic using safe DOM construction (`textContent`), Base64URL decoding, and client-side tamper triggers. |

---

## Hardened 9-Stage Verification Pipeline

Every call to `POST /api/tokens/verify` runs these checks in strict order:

1. **Structure (`structure`)**: Requires 3 non-empty Base64URL segments (`header.payload.signature`) with valid JSON object headers and payloads (`MALFORMED_TOKEN`).
2. **Algorithm Guard (`algorithm`)**: Rejects `alg=none` (`ALG_NONE_DOWNGRADE`), asymmetric algorithms such as `RS256`/`ES256`/`EdDSA` (`ALG_CONFUSION`), and any algorithm outside `("HS256",)` (`UNSUPPORTED_ALG`).
3. **Key Lifecycle (`key_status`)**: Enforces `kid` lookup against `KeyRing`:
   - `active` (`k-2026-q4-primary`): signing + verification.
   - `grace` (`k-2026-q3-grace`): verification-only with `KEY_ROTATION_GRACE` warning.
   - `retired` (`k-2026-q1-retired`): rejected with `KEY_RETIRED`.
4. **Cryptographic Signature (`signature`)**: Constant-time `hmac.compare_digest` over ASCII `header_b64.payload_b64` (`SIGNATURE_INVALID`).
5. **Issuer (`issuer`)**: Exact match against `expected_iss` (`ISSUER_MISMATCH`).
6. **Audience (`audience`)**: String or list membership check against `expected_aud` (`AUDIENCE_MISMATCH`).
7. **Temporal & Clock Skew (`temporal`)**: Enforces `exp > nbf`, bounded `clock_skew_seconds` (default `30s`, max `120s`), surfacing `CLOCK_SKEW_GRACE_EXP` / `CLOCK_SKEW_GRACE_NBF` warnings inside tolerance and `CLOCK_SKEW_EXCEEDED`, `TOKEN_EXPIRED`, `NBF_NOT_YET_VALID`, or `IAT_IN_FUTURE` outside tolerance.
8. **OAuth2 Scope (`scope`)**: Subset check for `required_scopes` (`SCOPE_INSUFFICIENT`).
9. **Pre-Auth-Safe JTI Replay (`replay`)**: Only consumes/records `jti` in `jti_replay_window` *after* cryptographic and claim checks pass (preventing unauthenticated attackers from burning a victim's `jti`), blocking duplicate presentations with `JTI_REPLAY_DETECTED`.

---

## Quickstart

```bash
# 1. Bytecode syntax check
python3 -m py_compile token_analyzer.py server.py run.py

# 2. Run built-in unit & HTTP integration self-tests
python3 run.py --self-test

# 3. Initialize tokenforge.db, seed realistic audit telemetry, and start workbench
python3 run.py
```

Open **http://127.0.0.1:8102** in your browser.

To wipe and reseed the SQLite audit log:

```bash
python3 run.py --reseed
```

---

## REST API Reference

| Method & Path | Description |
| :--- | :--- |
| `GET /api/health` | Returns service health, uptime, DB path, audit event count, active JTI replay count, and active/grace `kid`s. |
| `GET /api/keys` | Returns public key-rotation metadata (`kid`, `status`, `alg`, `notes`). Never exposes HMAC secrets. |
| `POST /api/tokens/issue` | Mints an `HS256` token with `iss`, `aud`, `sub`, `iat`, `nbf`, `exp`, `jti`, `scope`, and logs an `ISSUE` audit row. |
| `POST /api/tokens/verify` | Executes the 9-stage verifier (`expected_iss`, `expected_aud`, `required_scopes`, `clock_skew_seconds`, `enforce_replay`) and logs a `VERIFY` audit row. |
| `GET /api/audit-logs` | Paginated audit log query supporting `limit`, `offset`, `outcome` (`ALLOW`/`DENY`), `reason_code`, and `search`. |
| `GET /api/analytics/failure-modes` | Aggregates rejection reasons, percentages, `min`/`avg`/`p50`/`p95`/`p99`/`max` latency, key usage, and clock-skew metrics. |
