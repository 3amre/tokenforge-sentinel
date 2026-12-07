"""
TokenForge Sentinel — Zero-Dependency SQLite Store & HTTP REST Workbench Server.

Serves REST endpoints on 127.0.0.1:8102 using Python's standard `http.server`
and `sqlite3`, plus safe static asset serving for `web/`.
"""

from __future__ import annotations

import json
import mimetypes
import os
import secrets
import sqlite3
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from token_analyzer import (
    DEFAULT_AUDIENCE,
    DEFAULT_CLOCK_SKEW_SECONDS,
    DEFAULT_ISSUER,
    KeyRecord,
    KeyRing,
    ReplayTracker,
    TokenAnalyzer,
    aggregate_failure_modes,
)

MAX_BODY_BYTES = 64 * 1024
DEFAULT_WEB_DIR = Path(__file__).resolve().parent / "web"


class TokenForgeStore:
    """Thread-safe SQLite persistence layer for keys, JTI replay windows, and audit logs."""

    def __init__(self, db_path: str = "tokenforge.db") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
        self.initialize_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def initialize_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS signing_keys (
                    kid TEXT PRIMARY KEY,
                    secret_hex TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('active', 'grace', 'retired')),
                    alg TEXT NOT NULL DEFAULT 'HS256',
                    created_at REAL NOT NULL,
                    rotated_at REAL,
                    notes TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS jti_replay_window (
                    jti TEXT PRIMARY KEY,
                    sub TEXT NOT NULL,
                    aud TEXT NOT NULL,
                    first_seen_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 1
                );

                CREATE INDEX IF NOT EXISTS idx_jti_exp
                    ON jti_replay_window(expires_at);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    reason_detail TEXT NOT NULL,
                    alg TEXT,
                    kid TEXT,
                    iss TEXT,
                    aud TEXT,
                    sub TEXT,
                    jti TEXT,
                    scope TEXT,
                    skew_delta_sec REAL NOT NULL DEFAULT 0.0,
                    latency_ms REAL NOT NULL DEFAULT 0.0,
                    token_fingerprint TEXT,
                    client_ip TEXT,
                    scenario_tag TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_audit_created
                    ON audit_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_outcome
                    ON audit_logs(outcome);
                CREATE INDEX IF NOT EXISTS idx_audit_reason
                    ON audit_logs(reason_code);
                """
            )
            self._conn.commit()

    def load_or_init_keyring(self) -> KeyRing:
        """Load persisted lab keys from SQLite or initialize a rotated 3-key lifecycle."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT kid, secret_hex, status, alg, created_at, rotated_at, notes FROM signing_keys"
            ).fetchall()
            if rows:
                records = [
                    KeyRecord(
                        kid=row["kid"],
                        secret=bytes.fromhex(row["secret_hex"]),
                        status=row["status"],
                        alg=row["alg"],
                        created_at=float(row["created_at"]),
                        rotated_at=float(row["rotated_at"]) if row["rotated_at"] is not None else None,
                        notes=row["notes"],
                    )
                    for row in rows
                ]
                return KeyRing(records)

            now = time.time()
            initial_records = [
                KeyRecord(
                    kid="k-2026-q4-primary",
                    secret=secrets.token_bytes(32),
                    status="active",
                    created_at=now - 86400 * 7,
                    notes="Primary active HS256 signing & verification key.",
                ),
                KeyRecord(
                    kid="k-2026-q3-grace",
                    secret=secrets.token_bytes(32),
                    status="grace",
                    created_at=now - 86400 * 97,
                    rotated_at=now - 86400 * 7,
                    notes="Verification-only grace key for zero-downtime key rotation.",
                ),
                KeyRecord(
                    kid="k-2026-q1-retired",
                    secret=secrets.token_bytes(32),
                    status="retired",
                    created_at=now - 86400 * 240,
                    rotated_at=now - 86400 * 97,
                    notes="Retired key; tokens signed under this kid are rejected.",
                ),
            ]
            for rec in initial_records:
                self._conn.execute(
                    """
                    INSERT INTO signing_keys (kid, secret_hex, status, alg, created_at, rotated_at, notes)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec.kid,
                        rec.secret.hex(),
                        rec.status,
                        rec.alg,
                        rec.created_at,
                        rec.rotated_at,
                        rec.notes,
                    ),
                )
            self._conn.commit()
            return KeyRing(initial_records)

    def check_and_record_jti(
        self,
        jti: str,
        sub: str,
        aud: str,
        expires_at: float,
        now: float,
    ) -> Tuple[bool, int]:
        """Atomically purge expired JTIs and detect or register `jti`."""
        with self._lock:
            self._conn.execute("DELETE FROM jti_replay_window WHERE expires_at < ?", (now,))
            row = self._conn.execute(
                "SELECT hit_count FROM jti_replay_window WHERE jti = ?", (jti,)
            ).fetchone()
            if row is not None:
                new_hits = int(row["hit_count"]) + 1
                self._conn.execute(
                    "UPDATE jti_replay_window SET hit_count = ? WHERE jti = ?",
                    (new_hits, jti),
                )
                self._conn.commit()
                return True, new_hits

            self._conn.execute(
                """
                INSERT INTO jti_replay_window (jti, sub, aud, first_seen_at, expires_at, hit_count)
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (jti, sub, aud, now, expires_at),
            )
            self._conn.commit()
            return False, 1

    def record_jti_seed(
        self,
        jti: str,
        sub: str,
        aud: str,
        first_seen_at: float,
        expires_at: float,
        hit_count: int = 1,
    ) -> None:
        """Insert or update a JTI entry during database seeding."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jti_replay_window (jti, sub, aud, first_seen_at, expires_at, hit_count)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(jti) DO UPDATE SET hit_count = excluded.hit_count
                """,
                (jti, sub, aud, first_seen_at, expires_at, hit_count),
            )
            self._conn.commit()

    def get_replay_window_count(self, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM jti_replay_window WHERE expires_at >= ?", (ts,)
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def insert_audit_log(
        self,
        event_type: str,
        outcome: str,
        reason_code: str,
        reason_detail: str,
        alg: Optional[str] = None,
        kid: Optional[str] = None,
        iss: Optional[str] = None,
        aud: Optional[str] = None,
        sub: Optional[str] = None,
        jti: Optional[str] = None,
        scope: Optional[str] = None,
        skew_delta_sec: float = 0.0,
        latency_ms: float = 0.0,
        token_fingerprint: Optional[str] = None,
        client_ip: str = "127.0.0.1",
        scenario_tag: Optional[str] = None,
        created_at: Optional[float] = None,
    ) -> int:
        ts = float(created_at if created_at is not None else time.time())
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO audit_logs (
                    created_at, event_type, outcome, reason_code, reason_detail,
                    alg, kid, iss, aud, sub, jti, scope,
                    skew_delta_sec, latency_ms, token_fingerprint, client_ip, scenario_tag
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    event_type,
                    outcome,
                    reason_code,
                    reason_detail,
                    alg,
                    kid,
                    iss,
                    aud,
                    sub,
                    jti,
                    scope,
                    float(skew_delta_sec),
                    float(latency_ms),
                    token_fingerprint,
                    client_ip,
                    scenario_tag,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def count_audit_logs(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM audit_logs").fetchone()
            return int(row["cnt"]) if row else 0

    def query_audit_logs(
        self,
        limit: int = 50,
        offset: int = 0,
        outcome: Optional[str] = None,
        reason_code: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        safe_limit = max(1, min(200, int(limit)))
        safe_offset = max(0, int(offset))

        clauses: List[str] = []
        params: List[Any] = []
        if outcome and outcome.upper() in ("ALLOW", "DENY"):
            clauses.append("outcome = ?")
            params.append(outcome.upper())
        if reason_code:
            clauses.append("reason_code = ?")
            params.append(reason_code.strip())
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(reason_code LIKE ? OR reason_detail LIKE ? OR sub LIKE ? OR aud LIKE ? OR jti LIKE ? OR kid LIKE ? OR scenario_tag LIKE ?)"
            )
            params.extend([like] * 7)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM audit_logs {where_sql}", params
            ).fetchone()
            rows = self._conn.execute(
                f"""
                SELECT id, created_at, event_type, outcome, reason_code, reason_detail,
                       alg, kid, iss, aud, sub, jti, scope, skew_delta_sec,
                       latency_ms, token_fingerprint, client_ip, scenario_tag
                FROM audit_logs
                {where_sql}
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, safe_limit, safe_offset],
            ).fetchall()

        return {
            "total": int(total_row["cnt"]) if total_row else 0,
            "limit": safe_limit,
            "offset": safe_offset,
            "items": [dict(row) for row in rows],
        }

    def get_all_audit_rows(self, max_rows: int = 5000) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, created_at, event_type, outcome, reason_code, reason_detail,
                       alg, kid, iss, aud, sub, jti, scope, skew_delta_sec,
                       latency_ms, token_fingerprint, client_ip, scenario_tag
                FROM audit_logs
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (max_rows,),
            ).fetchall()
        return [dict(row) for row in rows]

    def reset_events(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM audit_logs")
            self._conn.execute("DELETE FROM jti_replay_window")
            self._conn.commit()


class TokenForgeContext:
    """Shared runtime state injected into the HTTP request handler."""

    def __init__(self, store: TokenForgeStore, web_dir: Path = DEFAULT_WEB_DIR) -> None:
        self.store = store
        self.web_dir = web_dir.resolve()
        self.started_at = time.time()
        keyring = store.load_or_init_keyring()
        replay_tracker = ReplayTracker(external_check_and_record=store.check_and_record_jti)
        self.analyzer = TokenAnalyzer(keyring=keyring, replay_tracker=replay_tracker)


class TokenForgeHandler(BaseHTTPRequestHandler):
    """HTTP request handler exposing REST API endpoints and static workbench files."""

    server_version = "TokenForgeSentinel/1.0"

    @property
    def ctx(self) -> TokenForgeContext:
        return self.server.context  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy per-request stderr spam during self-tests unless verbose
        if os.environ.get("TOKENFORGE_HTTP_LOG") == "1":
            super().log_message(format, *args)

    def _send_bytes(self, status: int, content_type: str, data: bytes, cache_control: str = "no-store") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", cache_control)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _send_error_json(self, status: int, message: str, code: str = "BAD_REQUEST") -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _read_json_body(self) -> Dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return {}
        try:
            content_length = int(length_header)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if content_length < 0:
            raise ValueError("Negative Content-Length header")
        if content_length > MAX_BODY_BYTES:
            raise OverflowError(f"Request body exceeds {MAX_BODY_BYTES} bytes limit")
        raw = self.rfile.read(content_length)
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid JSON payload: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object")
        return parsed

    def do_GET(self) -> None:
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path == "/api/health":
            self._handle_health()
            return
        if path == "/api/keys":
            self._handle_keys()
            return
        if path == "/api/audit-logs":
            self._handle_audit_logs(parsed_url.query)
            return
        if path == "/api/analytics/failure-modes":
            self._handle_failure_modes()
            return
        if path.startswith("/api/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown API endpoint: {path}", "NOT_FOUND")
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path == "/api/tokens/issue":
            self._handle_issue()
            return
        if path == "/api/tokens/verify":
            self._handle_verify()
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown POST endpoint: {path}", "NOT_FOUND")

    def _handle_health(self) -> None:
        keys = self.ctx.analyzer.keyring.list_public_keys()
        active_kid = next((k["kid"] for k in keys if k["status"] == "active"), None)
        grace_kids = [k["kid"] for k in keys if k["status"] == "grace"]
        self._send_json(
            HTTPStatus.OK,
            {
                "status": "ok",
                "service": "TokenForge Sentinel",
                "uptime_sec": round(time.time() - self.ctx.started_at, 2),
                "db_path": self.ctx.store.db_path,
                "total_audit_events": self.ctx.store.count_audit_logs(),
                "active_replay_jtis": self.ctx.store.get_replay_window_count(),
                "active_kid": active_kid,
                "grace_kids": grace_kids,
                "defaults": {
                    "iss": DEFAULT_ISSUER,
                    "aud": DEFAULT_AUDIENCE,
                    "clock_skew_seconds": DEFAULT_CLOCK_SKEW_SECONDS,
                },
            },
        )

    def _handle_keys(self) -> None:
        self._send_json(HTTPStatus.OK, {"keys": self.ctx.analyzer.keyring.list_public_keys()})

    def _handle_issue(self) -> None:
        try:
            body = self._read_json_body()
        except OverflowError as exc:
            self._send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(exc), "PAYLOAD_TOO_LARGE")
            return
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc), "INVALID_JSON")
            return

        started = time.perf_counter()
        try:
            ttl = int(body.get("ttl_seconds", 300))
            nbf_offset = int(body.get("nbf_offset_seconds", 0))
            allow_non_active = bool(body.get("allow_non_active_kid", False))
            result = self.ctx.analyzer.issue_token(
                sub=str(body.get("sub", "svc-checkout@tokenforge.local")),
                iss=body.get("iss") or DEFAULT_ISSUER,
                aud=body.get("aud") if body.get("aud") is not None else DEFAULT_AUDIENCE,
                scope=body.get("scope", "read:orders write:payments"),
                ttl_seconds=ttl,
                nbf_offset_seconds=nbf_offset,
                jti=body.get("jti"),
                kid=body.get("kid"),
                extra_claims=body.get("extra_claims") if isinstance(body.get("extra_claims"), dict) else None,
                allow_non_active_kid=allow_non_active,
            )
        except (ValueError, TypeError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc), "ISSUE_ERROR")
            return

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        payload = result["payload"]
        aud_val = payload["aud"] if isinstance(payload["aud"], str) else json.dumps(payload["aud"])
        client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        self.ctx.store.insert_audit_log(
            event_type="ISSUE",
            outcome="ALLOW",
            reason_code="TOKEN_ISSUED",
            reason_detail=f"Issued HS256 token signed by kid='{result['kid']}' ({result['key_status']}).",
            alg="HS256",
            kid=result["kid"],
            iss=payload["iss"],
            aud=aud_val,
            sub=payload["sub"],
            jti=payload["jti"],
            scope=payload["scope"],
            skew_delta_sec=0.0,
            latency_ms=latency_ms,
            token_fingerprint=result["token_fingerprint"],
            client_ip=client_ip,
            scenario_tag=body.get("scenario_tag") or "interactive_issue",
        )
        result["latency_ms"] = latency_ms
        self._send_json(HTTPStatus.CREATED, result)

    def _handle_verify(self) -> None:
        try:
            body = self._read_json_body()
        except OverflowError as exc:
            self._send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(exc), "PAYLOAD_TOO_LARGE")
            return
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc), "INVALID_JSON")
            return

        token = body.get("token")
        if not isinstance(token, str) or not token.strip():
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Field 'token' must be a non-empty string", "MISSING_TOKEN")
            return

        try:
            clock_skew = body.get("clock_skew_seconds")
            clock_skew_int = int(clock_skew) if clock_skew is not None else None
        except (ValueError, TypeError):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Field 'clock_skew_seconds' must be an integer", "BAD_PARAM")
            return

        enforce_replay = bool(body.get("enforce_replay", True))
        verification = self.ctx.analyzer.verify_token(
            token=token,
            expected_iss=body.get("expected_iss") or DEFAULT_ISSUER,
            expected_aud=body.get("expected_aud") or DEFAULT_AUDIENCE,
            required_scopes=body.get("required_scopes"),
            clock_skew_seconds=clock_skew_int,
            enforce_replay=enforce_replay,
        )

        client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        self.ctx.store.insert_audit_log(
            event_type="VERIFY",
            outcome=verification["outcome"],
            reason_code=verification["reason_code"],
            reason_detail=verification["reason_detail"],
            alg=verification["alg"],
            kid=verification["kid"],
            iss=verification["iss"],
            aud=verification["aud"],
            sub=verification["sub"],
            jti=verification["jti"],
            scope=verification["scope"],
            skew_delta_sec=verification["skew_delta_sec"],
            latency_ms=verification["latency_ms"],
            token_fingerprint=verification["token_fingerprint"],
            client_ip=client_ip,
            scenario_tag=body.get("scenario_tag") or "interactive_verify",
        )
        self._send_json(HTTPStatus.OK, verification)

    def _handle_audit_logs(self, query_string: str) -> None:
        qs = parse_qs(query_string)
        try:
            limit = int(qs.get("limit", ["50"])[0])
            offset = int(qs.get("offset", ["0"])[0])
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid limit or offset parameter", "BAD_PARAM")
            return

        outcome = qs.get("outcome", [None])[0]
        reason_code = qs.get("reason_code", [None])[0]
        search = qs.get("search", [None])[0]
        data = self.ctx.store.query_audit_logs(
            limit=limit,
            offset=offset,
            outcome=outcome,
            reason_code=reason_code,
            search=search,
        )
        self._send_json(HTTPStatus.OK, data)

    def _handle_failure_modes(self) -> None:
        rows = self.ctx.store.get_all_audit_rows()
        analytics = aggregate_failure_modes(rows)
        analytics["keys"] = self.ctx.analyzer.keyring.list_public_keys()
        analytics["active_replay_jtis"] = self.ctx.store.get_replay_window_count()
        self._send_json(HTTPStatus.OK, analytics)

    def _serve_static(self, raw_path: str) -> None:
        rel_path = "index.html" if raw_path in ("", "/") else raw_path.lstrip("/")
        candidate = (self.ctx.web_dir / rel_path).resolve()
        try:
            is_inside = os.path.commonpath([str(self.ctx.web_dir), str(candidate)]) == str(self.ctx.web_dir)
        except ValueError:
            is_inside = False

        if not is_inside or not candidate.is_file():
            self._send_error_json(HTTPStatus.NOT_FOUND, "Static resource not found", "NOT_FOUND")
            return

        mime_type, _ = mimetypes.guess_type(str(candidate))
        if candidate.suffix in (".html", ".css", ".js"):
            content_type = f"{mime_type or 'text/plain'}; charset=utf-8"
        else:
            content_type = mime_type or "application/octet-stream"

        data = candidate.read_bytes()
        self._send_bytes(HTTPStatus.OK, content_type, data, cache_control="no-cache")


def create_server(
    host: str = "127.0.0.1",
    port: int = 8102,
    db_path: str = "tokenforge.db",
    web_dir: Path = DEFAULT_WEB_DIR,
) -> Tuple[ThreadingHTTPServer, TokenForgeContext]:
    """Instantiate the SQLite store, analyzer context, and ThreadingHTTPServer."""
    store = TokenForgeStore(db_path=db_path)
    context = TokenForgeContext(store=store, web_dir=web_dir)
    httpd = ThreadingHTTPServer((host, port), TokenForgeHandler)
    httpd.daemon_threads = True
    httpd.context = context  # type: ignore[attr-defined]
    return httpd, context
