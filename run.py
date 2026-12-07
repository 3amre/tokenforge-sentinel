"""
TokenForge Sentinel — CLI Entrypoint, Realistic Telemetry Seeder & Self-Test Suite.

Usage:
    python3 run.py                # Initialize tokenforge.db, seed if empty, serve on 127.0.0.1:8102
    python3 run.py --reseed       # Reset and reseed realistic audit events, then serve
    python3 run.py --self-test    # Run unit + HTTP integration test suite and exit
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from server import TokenForgeContext, create_server
from token_analyzer import (
    DEFAULT_AUDIENCE,
    DEFAULT_ISSUER,
    TokenAnalyzer,
    b64url_encode,
    compute_percentile,
)


def _craft_raw_token(header: Dict[str, Any], payload: Dict[str, Any], secret: Optional[bytes] = None) -> str:
    """Helper for generating tampered or attack-scenario JWT strings."""
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    if secret is None:
        return f"{h_b64}.{p_b64}."
    sig = hmac.new(secret, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{b64url_encode(sig)}"


def seed_database(ctx: TokenForgeContext, force: bool = False) -> int:
    """
    Idempotently seed realistic OAuth2/JWT lifecycle & failure-mode audit events.
    Returns the number of newly seeded events.
    """
    if force:
        ctx.store.reset_events()
    elif ctx.store.count_audit_logs() > 0:
        return 0

    now = time.time()
    analyzer = ctx.analyzer
    primary_key = analyzer.keyring.get_active_key()
    seeded = 0

    def log_verify_scenario(
        token: str,
        scenario_tag: str,
        offset_sec: float,
        expected_iss: str = DEFAULT_ISSUER,
        expected_aud: str = DEFAULT_AUDIENCE,
        required_scopes: Optional[str] = None,
        clock_skew_seconds: int = 30,
        enforce_replay: bool = True,
        verify_now: Optional[float] = None,
        client_ip: str = "10.24.8.15",
    ) -> Dict[str, Any]:
        nonlocal seeded
        res = analyzer.verify_token(
            token=token,
            expected_iss=expected_iss,
            expected_aud=expected_aud,
            required_scopes=required_scopes,
            clock_skew_seconds=clock_skew_seconds,
            enforce_replay=enforce_replay,
            now=verify_now if verify_now is not None else now,
        )
        ctx.store.insert_audit_log(
            event_type="VERIFY",
            outcome=res["outcome"],
            reason_code=res["reason_code"],
            reason_detail=res["reason_detail"],
            alg=res["alg"],
            kid=res["kid"],
            iss=res["iss"],
            aud=res["aud"],
            sub=res["sub"],
            jti=res["jti"],
            scope=res["scope"],
            skew_delta_sec=res["skew_delta_sec"],
            latency_ms=res["latency_ms"],
            token_fingerprint=res["token_fingerprint"],
            client_ip=client_ip,
            scenario_tag=scenario_tag,
            created_at=now - offset_sec,
        )
        seeded += 1
        return res

    def log_issue_scenario(
        issued: Dict[str, Any],
        scenario_tag: str,
        offset_sec: float,
        client_ip: str = "10.24.1.40",
    ) -> None:
        nonlocal seeded
        p = issued["payload"]
        aud_str = p["aud"] if isinstance(p["aud"], str) else json.dumps(p["aud"])
        ctx.store.insert_audit_log(
            event_type="ISSUE",
            outcome="ALLOW",
            reason_code="TOKEN_ISSUED",
            reason_detail=f"Minted HS256 token under kid='{issued['kid']}' ({issued['key_status']}).",
            alg="HS256",
            kid=issued["kid"],
            iss=p["iss"],
            aud=aud_str,
            sub=p["sub"],
            jti=p["jti"],
            scope=p["scope"],
            skew_delta_sec=0.0,
            latency_ms=0.142,
            token_fingerprint=issued["token_fingerprint"],
            client_ip=client_ip,
            scenario_tag=scenario_tag,
            created_at=now - offset_sec,
        )
        seeded += 1

    # 1. Healthy issued & verified primary-key tokens
    healthy_subjects = [
        ("svc-checkout@tokenforge.local", "read:orders write:payments", "10.24.4.12"),
        ("user-alice@acme.corp", "read:profile read:orders", "172.16.20.44"),
        ("svc-ledger@tokenforge.local", "read:ledger write:entries", "10.24.4.19"),
        ("user-bob@acme.corp", "read:profile", "172.16.20.89"),
    ]
    for idx, (sub, scope, ip) in enumerate(healthy_subjects):
        issued = analyzer.issue_token(
            sub=sub,
            scope=scope,
            ttl_seconds=900,
            now=now - (3600 - idx * 300),
        )
        log_issue_scenario(issued, "baseline_issue", 3600 - idx * 300, client_ip=ip)
        log_verify_scenario(
            issued["token"],
            "baseline_verify",
            3580 - idx * 300,
            required_scopes=scope.split()[0],
            client_ip=ip,
        )

    # 2. Key-rotation grace period transitions (older key still accepted cleanly)
    for idx in range(2):
        grace_tok = analyzer.issue_token(
            sub=f"svc-worker-{idx}@tokenforge.local",
            scope="read:jobs write:status",
            ttl_seconds=1200,
            kid="k-2026-q3-grace",
            now=now - (2400 - idx * 200),
            allow_non_active_kid=True,
        )
        log_verify_scenario(grace_tok["token"], "key_rotation_grace", 2350 - idx * 200, client_ip="10.24.9.33")

    # 3. Retired key rejection
    retired_tok = analyzer.issue_token(
        sub="legacy-cron@tokenforge.local",
        scope="read:reports",
        ttl_seconds=1800,
        kid="k-2026-q1-retired",
        now=now - 1800,
        allow_non_active_kid=True,
    )
    log_verify_scenario(retired_tok["token"], "key_rotation_retired", 1780, client_ip="10.24.99.7")

    # 4. Expired tokens
    for idx, age in enumerate([900, 1800, 4200]):
        exp_tok = analyzer.issue_token(
            sub=f"mobile-client-{idx}@acme.corp",
            scope="read:orders",
            ttl_seconds=300,
            now=now - age,
        )
        log_verify_scenario(exp_tok["token"], "expired_token", 1600 - idx * 120, client_ip="198.51.100.24")

    # 5. Clock-skew edge cases (within tolerance vs exceeded vs future nbf)
    skew_grace_exp = analyzer.issue_token(
        sub="edge-node-eu1@tokenforge.local",
        scope="read:orders",
        ttl_seconds=300,
        now=now - 312,  # expired 12s ago, within 30s skew window
    )
    log_verify_scenario(skew_grace_exp["token"], "clock_skew_grace_exp", 1250, client_ip="10.30.1.8")

    skew_grace_nbf = analyzer.issue_token(
        sub="edge-node-us2@tokenforge.local",
        scope="read:orders",
        ttl_seconds=600,
        nbf_offset_seconds=14,  # 14s in future, within 30s skew window
        now=now,
    )
    log_verify_scenario(skew_grace_nbf["token"], "clock_skew_grace_nbf", 1180, client_ip="10.30.2.9")

    skew_exceeded = analyzer.issue_token(
        sub="edge-node-ap1@tokenforge.local",
        scope="read:orders",
        ttl_seconds=300,
        now=now - 348,  # expired 48s ago, just past 30s skew window
    )
    log_verify_scenario(skew_exceeded["token"], "clock_skew_exceeded", 1120, client_ip="10.30.3.14")

    nbf_future = analyzer.issue_token(
        sub="batch-scheduler@tokenforge.local",
        scope="write:jobs",
        ttl_seconds=600,
        nbf_offset_seconds=95,
        now=now,
    )
    log_verify_scenario(nbf_future["token"], "nbf_future_rejected", 1040, client_ip="10.30.4.21")

    # 6. Audience & Issuer mismatches (confused deputy prevention)
    for idx, wrong_aud in enumerate(["billing-internal", "analytics-export"]):
        aud_tok = analyzer.issue_token(
            sub=f"svc-billing-{idx}@tokenforge.local",
            aud=wrong_aud,
            scope="read:invoices",
            ttl_seconds=600,
            now=now - 900,
        )
        log_verify_scenario(
            aud_tok["token"],
            "audience_mismatch",
            960 - idx * 60,
            expected_aud=DEFAULT_AUDIENCE,
            client_ip="10.24.12.50",
        )

    iss_tok = analyzer.issue_token(
        sub="external-federated@partner.io",
        iss="https://untrusted-idp.example",
        scope="read:orders",
        ttl_seconds=600,
        now=now - 800,
    )
    log_verify_scenario(iss_tok["token"], "issuer_mismatch", 820, client_ip="203.0.113.77")

    # 7. Scope insufficiency (privilege escalation attempt)
    low_scope_tok = analyzer.issue_token(
        sub="readonly-viewer@acme.corp",
        scope="read:profile",
        ttl_seconds=600,
        now=now - 700,
    )
    log_verify_scenario(
        low_scope_tok["token"],
        "scope_insufficient",
        710,
        required_scopes="admin:keys:write",
        client_ip="172.16.40.12",
    )

    # 8. JTI replay attack simulation (1 valid presentation + 2 blocked replays)
    replay_tok = analyzer.issue_token(
        sub="svc-transfer@tokenforge.local",
        scope="write:payments",
        ttl_seconds=900,
        jti="jti-seeded-replay-demo-01",
        now=now - 500,
    )
    log_verify_scenario(replay_tok["token"], "replay_initial_allow", 520, client_ip="10.24.4.90")
    log_verify_scenario(replay_tok["token"], "replay_attempt_1", 490, client_ip="198.51.100.99")
    log_verify_scenario(replay_tok["token"], "replay_attempt_2", 460, client_ip="198.51.100.99")

    # 9. Algorithm downgrade (`alg=none`) & algorithm confusion (`RS256` -> HMAC)
    alg_none_tok = _craft_raw_token(
        {"alg": "none", "typ": "JWT"},
        {
            "iss": DEFAULT_ISSUER,
            "sub": "attacker@evil.local",
            "aud": DEFAULT_AUDIENCE,
            "iat": int(now - 60),
            "nbf": int(now - 60),
            "exp": int(now + 600),
            "jti": "jti-alg-none-01",
            "scope": "admin:keys:write",
        },
        secret=None,
    )
    log_verify_scenario(alg_none_tok, "alg_none_downgrade", 410, client_ip="203.0.113.19")

    alg_confusion_tok = _craft_raw_token(
        {"alg": "RS256", "typ": "JWT", "kid": primary_key.kid},
        {
            "iss": DEFAULT_ISSUER,
            "sub": "attacker-rs256@evil.local",
            "aud": DEFAULT_AUDIENCE,
            "iat": int(now - 60),
            "nbf": int(now - 60),
            "exp": int(now + 600),
            "jti": "jti-alg-confusion-01",
            "scope": "admin:keys:write",
        },
        secret=primary_key.secret,
    )
    log_verify_scenario(alg_confusion_tok, "alg_confusion_rs256", 350, client_ip="203.0.113.20")

    # 10. Signature tampering (payload mutated after valid signing)
    valid_for_tamper = analyzer.issue_token(
        sub="user-charlie@acme.corp",
        scope="read:profile",
        ttl_seconds=600,
        now=now - 300,
    )
    parts = valid_for_tamper["token"].split(".")
    tampered_payload = dict(valid_for_tamper["payload"])
    tampered_payload["scope"] = "read:profile admin:all"
    tampered_p_b64 = b64url_encode(json.dumps(tampered_payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    tampered_tok = f"{parts[0]}.{tampered_p_b64}.{parts[2]}"
    log_verify_scenario(tampered_tok, "signature_tampered", 290, client_ip="198.51.100.45")

    # 11. Malformed token
    log_verify_scenario("eyJhbGciOiJIUzI1NiJ9.only-two-segments", "malformed_structure", 210, client_ip="203.0.113.88")

    return seeded


class TokenForgeSelfTest(unittest.TestCase):
    """Comprehensive unit and HTTP integration tests using only Python stdlib."""

    def test_01_issue_and_verify_roundtrip(self) -> None:
        analyzer = TokenAnalyzer()
        issued = analyzer.issue_token(sub="alice@test", scope="read:orders write:orders")
        res = analyzer.verify_token(issued["token"], required_scopes="read:orders")
        self.assertTrue(res["valid"])
        self.assertEqual(res["outcome"], "ALLOW")
        self.assertEqual(res["reason_code"], "VALID_TOKEN")

    def test_02_signature_tamper_does_not_burn_jti(self) -> None:
        analyzer = TokenAnalyzer()
        issued = analyzer.issue_token(sub="alice@test", scope="read:orders")
        h_b64, _, s_b64 = issued["token"].split(".")
        tampered_payload = dict(issued["payload"])
        tampered_payload["sub"] = "admin@test"
        bad_p_b64 = b64url_encode(json.dumps(tampered_payload, separators=(",", ":")).encode("utf-8"))
        tampered_tok = f"{h_b64}.{bad_p_b64}.{s_b64}"

        bad_res = analyzer.verify_token(tampered_tok)
        self.assertFalse(bad_res["valid"])
        self.assertEqual(bad_res["reason_code"], "SIGNATURE_INVALID")

        # Original legitimate token with the same jti must still verify cleanly
        good_res = analyzer.verify_token(issued["token"])
        self.assertTrue(good_res["valid"])
        self.assertEqual(good_res["reason_code"], "VALID_TOKEN")

        # Replaying the legitimate token a second time must be blocked
        replay_res = analyzer.verify_token(issued["token"])
        self.assertFalse(replay_res["valid"])
        self.assertEqual(replay_res["reason_code"], "JTI_REPLAY_DETECTED")

    def test_03_algorithm_downgrade_and_confusion(self) -> None:
        analyzer = TokenAnalyzer()
        now = time.time()
        none_tok = _craft_raw_token(
            {"alg": "none", "typ": "JWT"},
            {
                "iss": DEFAULT_ISSUER,
                "sub": "attacker",
                "aud": DEFAULT_AUDIENCE,
                "iat": int(now),
                "nbf": int(now),
                "exp": int(now + 300),
                "jti": "jti-none-1",
                "scope": "admin",
            },
        )
        res_none = analyzer.verify_token(none_tok, now=now)
        self.assertFalse(res_none["valid"])
        self.assertEqual(res_none["reason_code"], "ALG_NONE_DOWNGRADE")

        key = analyzer.keyring.get_active_key()
        rs_tok = _craft_raw_token(
            {"alg": "RS256", "typ": "JWT", "kid": key.kid},
            {
                "iss": DEFAULT_ISSUER,
                "sub": "attacker",
                "aud": DEFAULT_AUDIENCE,
                "iat": int(now),
                "nbf": int(now),
                "exp": int(now + 300),
                "jti": "jti-rs-1",
                "scope": "admin",
            },
            secret=key.secret,
        )
        res_rs = analyzer.verify_token(rs_tok, now=now)
        self.assertFalse(res_rs["valid"])
        self.assertEqual(res_rs["reason_code"], "ALG_CONFUSION")

    def test_04_clock_skew_and_key_rotation_boundaries(self) -> None:
        analyzer = TokenAnalyzer()
        base = 1_700_000_000.0
        tok = analyzer.issue_token(ttl_seconds=100, now=base)

        # +15s past exp within 30s skew -> ALLOW with warning
        grace_res = analyzer.verify_token(tok["token"], clock_skew_seconds=30, now=base + 115, enforce_replay=False)
        self.assertTrue(grace_res["valid"])
        self.assertEqual(grace_res["reason_code"], "CLOCK_SKEW_GRACE_EXP")

        # +45s past exp -> CLOCK_SKEW_EXCEEDED
        exceeded_res = analyzer.verify_token(tok["token"], clock_skew_seconds=30, now=base + 145, enforce_replay=False)
        self.assertFalse(exceeded_res["valid"])
        self.assertEqual(exceeded_res["reason_code"], "CLOCK_SKEW_EXCEEDED")

        # Grace key accepted, retired key rejected
        grace_key_tok = analyzer.issue_token(
            kid="k-2026-q3-grace", allow_non_active_kid=True, ttl_seconds=300, now=base
        )
        gk_res = analyzer.verify_token(grace_key_tok["token"], now=base + 10)
        self.assertTrue(gk_res["valid"])
        self.assertEqual(gk_res["reason_code"], "KEY_ROTATION_GRACE")

        retired_key_tok = analyzer.issue_token(
            kid="k-2026-q1-retired", allow_non_active_kid=True, ttl_seconds=300, now=base
        )
        rk_res = analyzer.verify_token(retired_key_tok["token"], now=base + 10)
        self.assertFalse(rk_res["valid"])
        self.assertEqual(rk_res["reason_code"], "KEY_RETIRED")

    def test_05_audience_issuer_scope_and_percentiles(self) -> None:
        analyzer = TokenAnalyzer()
        issued = analyzer.issue_token(aud="billing-api", iss="https://other.idp", scope="read:profile")

        res_iss = analyzer.verify_token(issued["token"], enforce_replay=False)
        self.assertEqual(res_iss["reason_code"], "ISSUER_MISMATCH")

        res_aud = analyzer.verify_token(
            issued["token"], expected_iss="https://other.idp", expected_aud="admin-api", enforce_replay=False
        )
        self.assertEqual(res_aud["reason_code"], "AUDIENCE_MISMATCH")

        res_scope = analyzer.verify_token(
            issued["token"],
            expected_iss="https://other.idp",
            expected_aud="billing-api",
            required_scopes="write:ledger",
            enforce_replay=False,
        )
        self.assertEqual(res_scope["reason_code"], "SCOPE_INSUFFICIENT")

        self.assertEqual(compute_percentile([10, 20, 30, 40, 50], 50), 30.0)
        self.assertGreaterEqual(compute_percentile([1, 2, 3, 4, 100], 95), 80.0)

    def test_06_http_api_and_sqlite_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = str(Path(tmpdir) / "test_tokenforge.db")
            httpd, ctx = create_server(host="127.0.0.1", port=0, db_path=db_file)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                seeded = seed_database(ctx, force=True)
                self.assertGreaterEqual(seeded, 20)
                # Verify idempotency
                self.assertEqual(seed_database(ctx, force=False), 0)

                base_url = f"http://127.0.0.1:{port}"

                # 1. GET /api/health
                with urlopen(f"{base_url}/api/health") as resp:
                    self.assertEqual(resp.status, 200)
                    health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["active_kid"], "k-2026-q4-primary")

                # 2. GET /api/keys ensures no secret leakage
                with urlopen(f"{base_url}/api/keys") as resp:
                    keys_body = resp.read().decode("utf-8")
                self.assertNotIn("secret", keys_body.lower())

                # 3. GET / serves HTML workbench
                with urlopen(f"{base_url}/") as resp:
                    html = resp.read().decode("utf-8")
                self.assertIn("TokenForge Sentinel", html)

                # 4. POST /api/tokens/issue
                issue_req = Request(
                    f"{base_url}/api/tokens/issue",
                    data=json.dumps({"sub": "integration-tester", "scope": "read:orders write:orders"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urlopen(issue_req) as resp:
                    self.assertEqual(resp.status, 201)
                    issued = json.loads(resp.read().decode("utf-8"))
                self.assertIn("token", issued)

                # 5. POST /api/tokens/verify (ALLOW, then replay DENY)
                verify_payload = json.dumps(
                    {"token": issued["token"], "required_scopes": "read:orders"}
                ).encode("utf-8")
                for expected_outcome, expected_code in [("ALLOW", "VALID_TOKEN"), ("DENY", "JTI_REPLAY_DETECTED")]:
                    v_req = Request(
                        f"{base_url}/api/tokens/verify",
                        data=verify_payload,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urlopen(v_req) as resp:
                        self.assertEqual(resp.status, 200)
                        v_data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(v_data["outcome"], expected_outcome)
                    self.assertEqual(v_data["reason_code"], expected_code)

                # 6. GET /api/audit-logs?outcome=DENY
                with urlopen(f"{base_url}/api/audit-logs?outcome=DENY&limit=10") as resp:
                    logs = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(logs["total"], 0)
                self.assertTrue(all(item["outcome"] == "DENY" for item in logs["items"]))

                # 7. GET /api/analytics/failure-modes
                with urlopen(f"{base_url}/api/analytics/failure-modes") as resp:
                    analytics = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(len(analytics["failure_modes"]), 0)
                self.assertIn("p95", analytics["latency_ms"])

                # 8. Invalid JSON returns 400
                bad_req = Request(
                    f"{base_url}/api/tokens/verify",
                    data=b"{not-json",
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(HTTPError) as err_ctx:
                    urlopen(bad_req)
                self.assertEqual(err_ctx.exception.code, 400)
            finally:
                httpd.shutdown()
                httpd.server_close()
                ctx.store.close()


def run_self_tests() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TokenForgeSelfTest)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="TokenForge Sentinel — OAuth2/JWT Security Workbench")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8102, help="Listen port (default: 8102)")
    parser.add_argument("--db", default="tokenforge.db", help="SQLite database path (default: tokenforge.db)")
    parser.add_argument("--reseed", action="store_true", help="Reset and reseed audit telemetry before serving")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit & HTTP self-tests and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    httpd, ctx = create_server(host=args.host, port=args.port, db_path=args.db)
    seeded = seed_database(ctx, force=args.reseed)
    total_events = ctx.store.count_audit_logs()

    print("=" * 68)
    print("  TokenForge Sentinel — Identity & Session Cryptographic Workbench")
    print("=" * 68)
    print(f"  Listening : http://{args.host}:{args.port}")
    print(f"  Database  : {Path(args.db).resolve()} ({total_events} audit events, +{seeded} seeded)")
    print(f"  Active KID: {ctx.analyzer.keyring.get_active_key().kid}")
    print("  Press Ctrl+C to stop.")
    print("=" * 68)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down TokenForge Sentinel...")
    finally:
        httpd.shutdown()
        httpd.server_close()
        ctx.store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
