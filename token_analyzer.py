"""
TokenForge Sentinel — Core Token Analyzer, Cryptographic Verifier & Telemetry Engine.

Zero-dependency Python 3 standard-library module implementing:
- Strict JWT-like (header.payload.signature) Base64URL parsing & structural checks
- Constant-time HMAC-SHA256 signing & verification with key-rotation lifecycle
- Algorithm downgrade (`alg=none`) and asymmetric/symmetric confusion (`RS256`->HMAC) detection
- Bounded clock-skew (`exp`, `nbf`, `iat`), issuer (`iss`), audience (`aud`), and `scope` checks
- Pre-auth-safe `jti` replay window tracking (only burned after cryptographic verification)
- Failure-mode aggregation and exact latency percentile calculation (p50, p95, p99)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

DEFAULT_ISSUER = "https://auth.tokenforge.local"
DEFAULT_AUDIENCE = "tokenforge-api"
DEFAULT_CLOCK_SKEW_SECONDS = 30
MAX_CLOCK_SKEW_SECONDS = 120
ALLOWED_ALGORITHMS = ("HS256",)
ASYMMETRIC_ALGS = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EDDSA"}
)

REASON_SEVERITY: Dict[str, int] = {
    "MALFORMED_TOKEN": 100,
    "ALG_NONE_DOWNGRADE": 95,
    "ALG_CONFUSION": 95,
    "UNSUPPORTED_ALG": 90,
    "MISSING_KID": 85,
    "KEY_UNKNOWN": 85,
    "KEY_RETIRED": 80,
    "SIGNATURE_INVALID": 90,
    "MISSING_REQUIRED_CLAIM": 75,
    "ISSUER_MISMATCH": 75,
    "AUDIENCE_MISMATCH": 75,
    "INVALID_TIME_WINDOW": 70,
    "IAT_IN_FUTURE": 65,
    "NBF_NOT_YET_VALID": 60,
    "CLOCK_SKEW_EXCEEDED": 55,
    "TOKEN_EXPIRED": 50,
    "SCOPE_INSUFFICIENT": 65,
    "JTI_REPLAY_DETECTED": 88,
}


def b64url_encode(data: bytes) -> str:
    """Encode raw bytes into unpadded URL-safe Base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    """Decode an unpadded URL-safe Base64 segment with strict length & character checks."""
    if not isinstance(segment, str) or not segment:
        raise ValueError("Empty Base64URL segment")
    if len(segment) % 4 == 1:
        raise ValueError("Invalid Base64URL segment length")
    for ch in segment:
        if not (ch.isalnum() or ch in "-_"):
            raise ValueError(f"Illegal character in Base64URL segment: {ch!r}")
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def token_fingerprint(token: str) -> str:
    """Return a non-reversible 16-char SHA-256 fingerprint prefix for audit logs."""
    return hashlib.sha256(token.encode("utf-8", errors="replace")).hexdigest()[:16]


def parse_scopes(scope_value: Any) -> List[str]:
    """Normalize OAuth2 scopes from space-delimited string or list into unique ordered list."""
    if scope_value is None:
        return []
    if isinstance(scope_value, str):
        parts = [item.strip() for item in scope_value.split() if item.strip()]
    elif isinstance(scope_value, (list, tuple)):
        parts = [str(item).strip() for item in scope_value if str(item).strip()]
    else:
        return []
    seen = set()
    ordered: List[str] = []
    for part in parts:
        if part not in seen:
            seen.add(part)
            ordered.append(part)
    return ordered


def compute_percentile(values: Sequence[float], pct: float) -> float:
    """Compute a linear-interpolated percentile (0..100) from numeric values."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return round(ordered[low], 3)
    weight = rank - low
    interpolated = ordered[low] * (1.0 - weight) + ordered[high] * weight
    return round(interpolated, 3)


@dataclass
class KeyRecord:
    """Represents an HMAC signing/verification key in the rotation lifecycle."""

    kid: str
    secret: bytes
    status: str  # 'active', 'grace', or 'retired'
    alg: str = "HS256"
    created_at: float = field(default_factory=time.time)
    rotated_at: Optional[float] = None
    notes: str = ""

    def public_metadata(self) -> Dict[str, Any]:
        """Return safe non-secret key metadata for API and UI display."""
        return {
            "kid": self.kid,
            "status": self.status,
            "alg": self.alg,
            "created_at": self.created_at,
            "rotated_at": self.rotated_at,
            "notes": self.notes,
        }


class KeyRing:
    """Thread-safe key rotation registry supporting active, grace, and retired keys."""

    def __init__(self, keys: Optional[Iterable[KeyRecord]] = None) -> None:
        self._lock = threading.RLock()
        self._keys: Dict[str, KeyRecord] = {}
        if keys is not None:
            for key in keys:
                self._keys[key.kid] = key
        else:
            now = time.time()
            self._keys = {
                "k-2026-q4-primary": KeyRecord(
                    kid="k-2026-q4-primary",
                    secret=secrets.token_bytes(32),
                    status="active",
                    created_at=now - 86400 * 7,
                    notes="Current primary HS256 signing and verification key.",
                ),
                "k-2026-q3-grace": KeyRecord(
                    kid="k-2026-q3-grace",
                    secret=secrets.token_bytes(32),
                    status="grace",
                    created_at=now - 86400 * 97,
                    rotated_at=now - 86400 * 7,
                    notes="Previous primary key in verification-only grace transition.",
                ),
                "k-2026-q1-retired": KeyRecord(
                    kid="k-2026-q1-retired",
                    secret=secrets.token_bytes(32),
                    status="retired",
                    created_at=now - 86400 * 240,
                    rotated_at=now - 86400 * 97,
                    notes="Decommissioned key; tokens signed with this kid must be rejected.",
                ),
            }

    def get(self, kid: str) -> Optional[KeyRecord]:
        with self._lock:
            return self._keys.get(kid)

    def get_active_key(self) -> KeyRecord:
        with self._lock:
            for key in self._keys.values():
                if key.status == "active":
                    return key
            raise RuntimeError("No active signing key configured in KeyRing")

    def list_public_keys(self) -> List[Dict[str, Any]]:
        with self._lock:
            order = {"active": 0, "grace": 1, "retired": 2}
            records = sorted(self._keys.values(), key=lambda k: (order.get(k.status, 9), k.kid))
            return [k.public_metadata() for k in records]

    def all_records(self) -> List[KeyRecord]:
        with self._lock:
            return list(self._keys.values())


class ReplayTracker:
    """Thread-safe JTI replay-window cache with optional external persistence hook."""

    def __init__(
        self,
        external_check_and_record: Optional[Callable[[str, str, str, float, float], Tuple[bool, int]]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._seen: Dict[str, float] = {}
        self._external_hook = external_check_and_record

    def _purge_expired(self, now: float) -> None:
        expired = [jti for jti, exp in self._seen.items() if exp < now]
        for jti in expired:
            del self._seen[jti]

    def check_and_record(
        self,
        jti: str,
        sub: str,
        aud: str,
        expires_at: float,
        now: Optional[float] = None,
    ) -> Tuple[bool, int]:
        """
        Check if `jti` has already been seen within its active window.

        Returns `(is_replay, hit_count)`.
        """
        ts = now if now is not None else time.time()
        if self._external_hook is not None:
            return self._external_hook(jti, sub, aud, expires_at, ts)

        with self._lock:
            self._purge_expired(ts)
            if jti in self._seen:
                return True, 2
            self._seen[jti] = expires_at
            return False, 1

    def size(self, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        with self._lock:
            self._purge_expired(ts)
            return len(self._seen)


class TokenAnalyzer:
    """Issues, parses, and strictly verifies HMAC-SHA256 JWT-like tokens."""

    def __init__(
        self,
        keyring: Optional[KeyRing] = None,
        replay_tracker: Optional[ReplayTracker] = None,
        default_issuer: str = DEFAULT_ISSUER,
        default_audience: str = DEFAULT_AUDIENCE,
        default_clock_skew: int = DEFAULT_CLOCK_SKEW_SECONDS,
    ) -> None:
        self.keyring = keyring or KeyRing()
        self.replay_tracker = replay_tracker or ReplayTracker()
        self.default_issuer = default_issuer
        self.default_audience = default_audience
        self.default_clock_skew = max(0, min(MAX_CLOCK_SKEW_SECONDS, int(default_clock_skew)))

    @staticmethod
    def parse_token(token: str) -> Dict[str, Any]:
        """Decode header and payload segments without trusting their contents."""
        if not isinstance(token, str) or not token.strip():
            raise ValueError("Token must be a non-empty string")
        raw = token.strip()
        segments = raw.split(".")
        if len(segments) != 3:
            raise ValueError(f"Expected 3 JWT segments, got {len(segments)}")
        header_b64, payload_b64, sig_b64 = segments

        try:
            header_bytes = b64url_decode(header_b64)
            header = json.loads(header_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid JWT header encoding: {exc}") from exc

        try:
            payload_bytes = b64url_decode(payload_b64)
            payload = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid JWT payload encoding: {exc}") from exc

        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise ValueError("JWT header and payload must both be JSON objects")

        return {
            "header_b64": header_b64,
            "payload_b64": payload_b64,
            "signature_b64": sig_b64,
            "header": header,
            "payload": payload,
            "signing_input": f"{header_b64}.{payload_b64}".encode("ascii"),
            "fingerprint": token_fingerprint(raw),
        }

    def issue_token(
        self,
        sub: str = "svc-checkout@tokenforge.local",
        iss: Optional[str] = None,
        aud: Optional[Any] = None,
        scope: Any = "read:orders write:payments",
        ttl_seconds: int = 300,
        nbf_offset_seconds: int = 0,
        jti: Optional[str] = None,
        kid: Optional[str] = None,
        extra_claims: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
        allow_non_active_kid: bool = False,
    ) -> Dict[str, Any]:
        """Mint an HMAC-SHA256 signed JWT with strict standard identity claims."""
        ts = int(now if now is not None else time.time())
        key = self.keyring.get(kid) if kid else self.keyring.get_active_key()
        if key is None:
            raise ValueError(f"Unknown signing key id: {kid}")
        if key.status != "active" and not allow_non_active_kid:
            raise ValueError(f"Key '{key.kid}' has status '{key.status}' and cannot mint new tokens")

        resolved_iss = (iss or self.default_issuer).strip()
        resolved_aud = aud if aud is not None else self.default_audience
        resolved_jti = (jti or f"jti-{secrets.token_urlsafe(12)}").strip()
        normalized_scopes = " ".join(parse_scopes(scope))

        header: Dict[str, Any] = {
            "alg": "HS256",
            "typ": "JWT",
            "kid": key.kid,
        }
        payload: Dict[str, Any] = {
            "iss": resolved_iss,
            "sub": str(sub),
            "aud": resolved_aud,
            "iat": ts,
            "nbf": ts + int(nbf_offset_seconds),
            "exp": ts + int(ttl_seconds),
            "jti": resolved_jti,
            "scope": normalized_scopes,
        }
        if extra_claims:
            for k, v in extra_claims.items():
                if k not in payload:
                    payload[k] = v

        header_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(key.secret, signing_input, hashlib.sha256).digest()
        sig_b64 = b64url_encode(signature)
        token = f"{header_b64}.{payload_b64}.{sig_b64}"

        return {
            "token": token,
            "header": header,
            "payload": payload,
            "kid": key.kid,
            "key_status": key.status,
            "token_fingerprint": token_fingerprint(token),
            "issued_at": ts,
        }

    def verify_token(
        self,
        token: str,
        expected_iss: Optional[str] = None,
        expected_aud: Optional[str] = None,
        required_scopes: Any = None,
        clock_skew_seconds: Optional[int] = None,
        enforce_replay: bool = True,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Perform strict multi-stage JWT validation and return an exhaustive telemetry trace.
        """
        started = time.perf_counter()
        ts = float(now if now is not None else time.time())
        exp_iss = (expected_iss or self.default_issuer).strip()
        exp_aud = (expected_aud or self.default_audience).strip()
        req_scopes = parse_scopes(required_scopes)
        skew = (
            self.default_clock_skew
            if clock_skew_seconds is None
            else max(0, min(MAX_CLOCK_SKEW_SECONDS, int(clock_skew_seconds)))
        )

        checks: List[Dict[str, Any]] = []
        failures: List[Tuple[str, str]] = []
        warnings: List[Tuple[str, str]] = []

        def record_check(name: str, status: str, code: str, detail: str) -> None:
            checks.append({"name": name, "status": status, "code": code, "detail": detail})
            if status == "FAIL":
                failures.append((code, detail))
            elif status == "WARN":
                warnings.append((code, detail))

        # 1. Structural & encoding parsing
        try:
            parsed = self.parse_token(token)
        except ValueError as exc:
            record_check("structure", "FAIL", "MALFORMED_TOKEN", str(exc))
            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            return {
                "valid": False,
                "outcome": "DENY",
                "reason_code": "MALFORMED_TOKEN",
                "reason_detail": str(exc),
                "checks": checks,
                "warnings": [],
                "header": None,
                "payload": None,
                "alg": None,
                "kid": None,
                "iss": None,
                "aud": None,
                "sub": None,
                "jti": None,
                "scope": None,
                "skew_delta_sec": 0.0,
                "latency_ms": latency_ms,
                "token_fingerprint": token_fingerprint(token or ""),
            }

        record_check("structure", "PASS", "VALID_STRUCTURE", "3 valid Base64URL segments with JSON header & payload.")
        header = parsed["header"]
        payload = parsed["payload"]
        alg_raw = header.get("alg")
        alg_str = str(alg_raw).strip() if alg_raw is not None else ""
        alg_upper = alg_str.upper()
        kid = header.get("kid")
        sig_b64 = parsed["signature_b64"]

        # 2. Algorithm allowlist & confusion guard
        if not alg_str or alg_upper == "NONE":
            record_check(
                "algorithm",
                "FAIL",
                "ALG_NONE_DOWNGRADE",
                f"Rejected insecure or missing algorithm header (alg={alg_raw!r}).",
            )
        elif alg_upper in ASYMMETRIC_ALGS:
            record_check(
                "algorithm",
                "FAIL",
                "ALG_CONFUSION",
                f"Rejected asymmetric algorithm '{alg_str}' on HMAC verifier (key-confusion risk).",
            )
        elif alg_str not in ALLOWED_ALGORITHMS:
            record_check(
                "algorithm",
                "FAIL",
                "UNSUPPORTED_ALG",
                f"Algorithm '{alg_str}' is outside allowlist {ALLOWED_ALGORITHMS}.",
            )
        else:
            record_check("algorithm", "PASS", "ALG_HS256", "Algorithm HS256 permitted by verifier policy.")

        # 3. Key lifecycle & rotation status
        key_record: Optional[KeyRecord] = None
        if not kid or not isinstance(kid, str):
            record_check("key_status", "FAIL", "MISSING_KID", "Header missing required 'kid' key identifier.")
        else:
            key_record = self.keyring.get(kid)
            if key_record is None:
                record_check("key_status", "FAIL", "KEY_UNKNOWN", f"Key ID '{kid}' is not in trusted keyring.")
            elif key_record.status == "retired":
                record_check(
                    "key_status",
                    "FAIL",
                    "KEY_RETIRED",
                    f"Key ID '{kid}' is retired and no longer accepted for verification.",
                )
            elif key_record.status == "grace":
                record_check(
                    "key_status",
                    "WARN",
                    "KEY_ROTATION_GRACE",
                    f"Key ID '{kid}' is in rotation grace period; verify succeeds with rotation warning.",
                )
            else:
                record_check("key_status", "PASS", "KEY_ACTIVE", f"Key ID '{kid}' is active.")

        # 4. Constant-time HMAC-SHA256 signature verification
        sig_verified = False
        if not sig_b64:
            record_check("signature", "FAIL", "SIGNATURE_INVALID", "Token has an empty signature segment.")
        elif key_record is None:
            record_check(
                "signature",
                "FAIL",
                "SIGNATURE_INVALID",
                "Cannot verify signature without a valid trusted key record.",
            )
        else:
            try:
                provided_sig = b64url_decode(sig_b64)
                expected_sig = hmac.new(key_record.secret, parsed["signing_input"], hashlib.sha256).digest()
                if hmac.compare_digest(provided_sig, expected_sig):
                    sig_verified = True
                    record_check(
                        "signature",
                        "PASS",
                        "SIGNATURE_VALID",
                        "Constant-time HMAC-SHA256 digest matches header.payload.",
                    )
                else:
                    record_check(
                        "signature",
                        "FAIL",
                        "SIGNATURE_INVALID",
                        "HMAC-SHA256 signature mismatch (tampered header, payload, or wrong key).",
                    )
            except ValueError as exc:
                record_check("signature", "FAIL", "SIGNATURE_INVALID", f"Malformed signature encoding: {exc}")

        # 5. Issuer check
        token_iss = payload.get("iss")
        if not token_iss or not isinstance(token_iss, str):
            record_check("issuer", "FAIL", "MISSING_REQUIRED_CLAIM", "Missing or invalid 'iss' claim.")
        elif token_iss != exp_iss:
            record_check(
                "issuer",
                "FAIL",
                "ISSUER_MISMATCH",
                f"Issuer '{token_iss}' does not match expected '{exp_iss}'.",
            )
        else:
            record_check("issuer", "PASS", "ISSUER_MATCH", f"Issuer '{token_iss}' verified.")

        # 6. Audience check
        token_aud = payload.get("aud")
        aud_matched = False
        if token_aud is None or token_aud == "" or token_aud == []:
            record_check("audience", "FAIL", "MISSING_REQUIRED_CLAIM", "Missing 'aud' audience claim.")
        else:
            if isinstance(token_aud, str):
                aud_matched = token_aud == exp_aud
            elif isinstance(token_aud, list):
                aud_matched = exp_aud in [str(item) for item in token_aud]
            if aud_matched:
                record_check("audience", "PASS", "AUDIENCE_MATCH", f"Audience matches expected '{exp_aud}'.")
            else:
                record_check(
                    "audience",
                    "FAIL",
                    "AUDIENCE_MISMATCH",
                    f"Audience {token_aud!r} does not include expected '{exp_aud}'.",
                )

        # 7. Temporal claims (`exp`, `nbf`, `iat`) & bounded clock-skew
        exp_val = payload.get("exp")
        nbf_val = payload.get("nbf")
        iat_val = payload.get("iat")
        skew_delta = 0.0
        exp_num: Optional[float] = None

        if not isinstance(exp_val, (int, float)) or isinstance(exp_val, bool):
            record_check("temporal", "FAIL", "MISSING_REQUIRED_CLAIM", "Missing or non-numeric 'exp' claim.")
        elif not isinstance(nbf_val, (int, float)) or isinstance(nbf_val, bool):
            record_check("temporal", "FAIL", "MISSING_REQUIRED_CLAIM", "Missing or non-numeric 'nbf' claim.")
        else:
            exp_num = float(exp_val)
            nbf_num = float(nbf_val)
            if exp_num <= nbf_num:
                record_check(
                    "temporal",
                    "FAIL",
                    "INVALID_TIME_WINDOW",
                    f"Invalid claim window: exp ({exp_num}) <= nbf ({nbf_num}).",
                )
            elif isinstance(iat_val, (int, float)) and not isinstance(iat_val, bool) and (float(iat_val) - ts) > skew:
                skew_delta = round(float(iat_val) - ts, 3)
                record_check(
                    "temporal",
                    "FAIL",
                    "IAT_IN_FUTURE",
                    f"'iat' is {skew_delta}s in the future (exceeds {skew}s skew leeway).",
                )
            elif ts < nbf_num:
                delta = round(nbf_num - ts, 3)
                skew_delta = -delta
                if delta <= skew:
                    record_check(
                        "temporal",
                        "WARN",
                        "CLOCK_SKEW_GRACE_NBF",
                        f"Token 'nbf' is {delta}s ahead of clock; permitted within {skew}s skew tolerance.",
                    )
                else:
                    record_check(
                        "temporal",
                        "FAIL",
                        "NBF_NOT_YET_VALID",
                        f"Token not valid for another {delta}s (exceeds {skew}s skew tolerance).",
                    )
            elif ts > exp_num:
                delta = round(ts - exp_num, 3)
                skew_delta = delta
                if delta <= skew:
                    record_check(
                        "temporal",
                        "WARN",
                        "CLOCK_SKEW_GRACE_EXP",
                        f"Token expired {delta}s ago; permitted within {skew}s clock-skew tolerance.",
                    )
                elif delta <= max(skew * 2, skew + 30):
                    record_check(
                        "temporal",
                        "FAIL",
                        "CLOCK_SKEW_EXCEEDED",
                        f"Token expired {delta}s ago (just outside {skew}s clock-skew tolerance).",
                    )
                else:
                    record_check(
                        "temporal",
                        "FAIL",
                        "TOKEN_EXPIRED",
                        f"Token expired {delta}s ago.",
                    )
            else:
                record_check("temporal", "PASS", "TEMPORAL_VALID", "Token is within valid [nbf, exp] window.")

        # 8. OAuth2 scope authorization check
        token_scopes = parse_scopes(payload.get("scope"))
        if req_scopes:
            missing_scopes = [s for s in req_scopes if s not in token_scopes]
            if missing_scopes:
                record_check(
                    "scope",
                    "FAIL",
                    "SCOPE_INSUFFICIENT",
                    f"Missing required scope(s): {', '.join(missing_scopes)}.",
                )
            else:
                record_check(
                    "scope",
                    "PASS",
                    "SCOPE_AUTHORIZED",
                    f"All required scopes present ({', '.join(req_scopes)}).",
                )
        else:
            record_check("scope", "PASS", "SCOPE_PRESENT", f"Token scopes parsed: {token_scopes or ['<none>']}.")

        # 9. JTI replay protection (pre-auth-safe: only consume JTI if cryptographic/claim checks passed)
        jti = payload.get("jti")
        sub = str(payload.get("sub", ""))
        aud_str = token_aud if isinstance(token_aud, str) else json.dumps(token_aud) if token_aud is not None else ""
        prior_failures = list(failures)

        if not jti or not isinstance(jti, str):
            record_check("replay", "FAIL", "MISSING_REQUIRED_CLAIM", "Missing required 'jti' unique token ID.")
        elif not enforce_replay:
            record_check("replay", "PASS", "REPLAY_CHECK_SKIPPED", "Replay enforcement disabled for diagnostic run.")
        elif prior_failures or not sig_verified:
            record_check(
                "replay",
                "PASS",
                "REPLAY_DEFERRED",
                "JTI not consumed because earlier cryptographic/claim checks already failed.",
            )
        else:
            replay_expiry = (exp_num if exp_num is not None else ts + 300.0) + float(skew)
            is_replay, hit_count = self.replay_tracker.check_and_record(
                jti=jti,
                sub=sub,
                aud=aud_str,
                expires_at=replay_expiry,
                now=ts,
            )
            if is_replay:
                record_check(
                    "replay",
                    "FAIL",
                    "JTI_REPLAY_DETECTED",
                    f"Replay detected for jti='{jti}' (seen {hit_count} times within active TTL window).",
                )
            else:
                record_check(
                    "replay",
                    "PASS",
                    "JTI_UNIQUE",
                    f"First presentation of jti='{jti}' recorded in replay window.",
                )

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        if failures:
            failures_sorted = sorted(failures, key=lambda item: REASON_SEVERITY.get(item[0], 10), reverse=True)
            primary_code, primary_detail = failures_sorted[0]
            outcome = "DENY"
            valid = False
        elif warnings:
            primary_code, primary_detail = warnings[0]
            outcome = "ALLOW"
            valid = True
        else:
            primary_code = "VALID_TOKEN"
            primary_detail = "All cryptographic, claim, rotation, and replay checks passed."
            outcome = "ALLOW"
            valid = True

        return {
            "valid": valid,
            "outcome": outcome,
            "reason_code": primary_code,
            "reason_detail": primary_detail,
            "checks": checks,
            "warnings": [{"code": c, "detail": d} for c, d in warnings],
            "header": header,
            "payload": payload,
            "alg": alg_str or None,
            "kid": kid if isinstance(kid, str) else None,
            "iss": token_iss if isinstance(token_iss, str) else None,
            "aud": aud_str or None,
            "sub": sub or None,
            "jti": jti if isinstance(jti, str) else None,
            "scope": " ".join(token_scopes),
            "skew_delta_sec": skew_delta,
            "latency_ms": latency_ms,
            "token_fingerprint": parsed["fingerprint"],
        }


def aggregate_failure_modes(audit_rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Aggregate rejection reasons, outcome counts, latency percentiles, key rotation
    activity, and clock-skew edge-case metrics from audit log rows.
    """
    total = len(audit_rows)
    allow_count = 0
    deny_count = 0
    verify_latencies: List[float] = []
    all_latencies: List[float] = []
    reason_counts: Dict[str, int] = {}
    key_usage: Dict[str, int] = {}
    alg_counts: Dict[str, int] = {}
    clock_skew_grace_count = 0
    clock_skew_rejected_count = 0
    replay_blocked_count = 0

    for row in audit_rows:
        outcome = str(row.get("outcome", "")).upper()
        event_type = str(row.get("event_type", "")).upper()
        reason = str(row.get("reason_code") or "UNKNOWN")
        kid = str(row.get("kid") or "none")
        alg = str(row.get("alg") or "none")
        lat = float(row.get("latency_ms") or 0.0)

        if lat > 0:
            all_latencies.append(lat)
            if event_type == "VERIFY":
                verify_latencies.append(lat)

        if outcome == "ALLOW":
            allow_count += 1
        elif outcome == "DENY":
            deny_count += 1
            reason_counts[reason] = reason_counts.get(reason, 0) + 1

        if reason in ("CLOCK_SKEW_GRACE_NBF", "CLOCK_SKEW_GRACE_EXP"):
            clock_skew_grace_count += 1
        elif reason in ("CLOCK_SKEW_EXCEEDED", "NBF_NOT_YET_VALID"):
            clock_skew_rejected_count += 1

        if reason == "JTI_REPLAY_DETECTED":
            replay_blocked_count += 1

        key_usage[kid] = key_usage.get(kid, 0) + 1
        alg_counts[alg] = alg_counts.get(alg, 0) + 1

    latency_source = verify_latencies if verify_latencies else all_latencies
    failure_modes = [
        {
            "reason_code": code,
            "count": count,
            "pct_of_denials": round((count / deny_count) * 100.0, 2) if deny_count else 0.0,
            "pct_of_total": round((count / total) * 100.0, 2) if total else 0.0,
            "severity": REASON_SEVERITY.get(code, 50),
        }
        for code, count in sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    return {
        "total_events": total,
        "allow_count": allow_count,
        "deny_count": deny_count,
        "deny_rate_pct": round((deny_count / total) * 100.0, 2) if total else 0.0,
        "replay_blocked_count": replay_blocked_count,
        "clock_skew_metrics": {
            "grace_allowed": clock_skew_grace_count,
            "skew_rejected": clock_skew_rejected_count,
        },
        "latency_ms": {
            "sample_count": len(latency_source),
            "min": round(min(latency_source), 3) if latency_source else 0.0,
            "avg": round(sum(latency_source) / len(latency_source), 3) if latency_source else 0.0,
            "p50": compute_percentile(latency_source, 50.0),
            "p95": compute_percentile(latency_source, 95.0),
            "p99": compute_percentile(latency_source, 99.0),
            "max": round(max(latency_source), 3) if latency_source else 0.0,
        },
        "failure_modes": failure_modes,
        "key_usage": [
            {"kid": k, "count": c} for k, c in sorted(key_usage.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "alg_distribution": [
            {"alg": a, "count": c} for a, c in sorted(alg_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
    }
