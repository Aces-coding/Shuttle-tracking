#!/usr/bin/env python3
"""Vohnt — CVG Bus Shuttle Interior Cleaning Tracker (Hardened Server).

Zero external dependencies (Python 3.10+ standard library only).

Security & deployment features:
- Password-only login (Admin + optional Viewer) with NO hardcoded passwords.
  Reads ADMIN_PASSWORD and optional VIEWER_PASSWORD from environment variables.
  On local startup without ADMIN_PASSWORD, generates a strong ephemeral random
  password and prints it once to the console (never allows unauthenticated access).
- PBKDF2-SHA256 salted password verification with constant-time hmac.compare_digest.
- Salted SHA-256 hashed session tokens in HttpOnly + SameSite=Strict cookies
  (Secure auto-enabled behind HTTPS proxy via X-Forwarded-Proto: https or
  FORCE_HTTPS_COOKIES=true), with sliding expiration.
- Revocable read-only share links (/share/<token>) managed by Admin.
- Strict static-file allowlist: ONLY /, /styles.css, /app.js, /manifest.json.
  Blocks server.py, *.py, *.json, *.blood, *.md, data/, dotfiles, and .. traversal.
- Authenticated photo serving (/api/photos/<uuid>) with strict UUID validation
  and realpath confinement inside DATA_DIR/uploads.
- Upload firewall: 8 MB cap + real magic-byte check (JPEG/PNG/WebP only),
  UUID-renamed storage, never trusts client filenames.
- Brute-force login rate limiter: 5 failed attempts -> 10-minute IP lockout (429).
- Optional ALLOWED_IPS firewall allowlist (empty = allow authenticated remote access).
- Strict security headers (CSP with no unsafe inline scripts, nosniff, DENY, etc.).
- Full Quarter (Q1–Q4) + Weekly tracking isolation backed by persistent DATA_DIR.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import tempfile
import threading
import time
import uuid
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

# ---------------- Configuration ----------------

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", str(APP_DIR / "data"))).resolve()
UPLOADS_DIR = (DATA_DIR / "uploads").resolve()
DB_PATH = (DATA_DIR / "db.json").resolve()

SESSION_COOKIE_NAME = "cvg_session"
SESSION_TTL_SECONDS = 7 * 24 * 60 * 60  # 7 days sliding expiration
MAX_JSON_BYTES = 2 * 1024 * 1024        # 2 MB for JSON API requests
MAX_IMPORT_BYTES = 25 * 1024 * 1024     # 25 MB for full JSON backup import
MAX_UPLOAD_BYTES = 8 * 1024 * 1024      # 8 MB per uploaded photo

LOCKOUT_MAX_ATTEMPTS = 5
LOCKOUT_WINDOW_SECONDS = 10 * 60        # 10 minutes
PBKDF2_ITERATIONS = 120_000

VALID_PRIORITIES = ("Lowest", "Alternate", "Highest")
VALID_GROUPS = ("Longterm", "Employee", "Other")
PHOTO_ID_RE = re.compile(r"^[0-9a-f]{32}$")
WEEK_KEY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
QUARTER_KEY_RE = re.compile(r"^\d{4}-Q[1-4]$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,128}$")

STATIC_ALLOWLIST = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/manifest.json": ("manifest.json", "application/manifest+json; charset=utf-8"),
}

# Exact 25-bus fleet from "Vohnt - CVG Bus Shuttle Interior Cleaning Q4"
# User override: start ALL 25 buses fresh as Incomplete (0 Complete, 25 Remaining),
# with blank notes and NO prior cleaning dates carried over.
DEFAULT_FLEET: list[dict[str, Any]] = [
    # Longterm (14 buses)
    {"busNumber": "50", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D5430", "priority": "Lowest"},
    {"busNumber": "51", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D4899", "priority": "Lowest"},
    {"busNumber": "52", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D5432", "priority": "Lowest"},
    {"busNumber": "53", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D5434", "priority": "Lowest"},
    {"busNumber": "54", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D5433", "priority": "Lowest"},
    {"busNumber": "55", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D5435", "priority": "Lowest"},
    {"busNumber": "56", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D5431", "priority": "Lowest"},
    {"busNumber": "57", "group": "Longterm", "model": "Ford E 350", "year": 2024, "plate": "D5600", "priority": "Lowest"},
    {"busNumber": "58", "group": "Longterm", "model": "Ford E 450", "year": 2025, "plate": "D5438", "priority": "Lowest"},
    {"busNumber": "59", "group": "Longterm", "model": "Ford E 450", "year": 2025, "plate": "D5437", "priority": "Lowest"},
    {"busNumber": "60", "group": "Longterm", "model": "Ford E 450", "year": 2025, "plate": "D5599", "priority": "Lowest"},
    {"busNumber": "61", "group": "Longterm", "model": "Ford E 450", "year": 2025, "plate": "D9592", "priority": "Lowest"},
    {"busNumber": "62", "group": "Longterm", "model": "Ford E 450", "year": 2025, "plate": "D9593", "priority": "Lowest"},
    {"busNumber": "63", "group": "Longterm", "model": "Ford E 450", "year": 2025, "plate": "D9594", "priority": "Lowest"},
    # Employee (11 buses)
    {"busNumber": "11", "group": "Employee", "model": "Ford F 650", "year": 2024, "plate": "KD6506", "priority": "Lowest"},
    {"busNumber": "12", "group": "Employee", "model": "Ford F 650", "year": 2024, "plate": "KD6506", "priority": "Lowest"},
    {"busNumber": "13", "group": "Employee", "model": "Ford F 650", "year": 2023, "plate": "KD6507", "priority": "Lowest"},
    {"busNumber": "16", "group": "Employee", "model": "Ford E 350", "year": 2023, "plate": "F2G639", "priority": "Lowest"},
    {"busNumber": "17", "group": "Employee", "model": "Ford E 350", "year": 2023, "plate": "F2G639", "priority": "Lowest"},
    {"busNumber": "18", "group": "Employee", "model": "Ford E 350", "year": 2023, "plate": "F2G640", "priority": "Lowest"},
    {"busNumber": "19", "group": "Employee", "model": "Ford E 450", "year": 2023, "plate": "B6X082", "priority": "Lowest"},
    {"busNumber": "20", "group": "Employee", "model": "Ford E 450", "year": 2023, "plate": "B6X081", "priority": "Lowest"},
    {"busNumber": "21", "group": "Employee", "model": "Ford E 450", "year": 2023, "plate": "EOC539", "priority": "Lowest"},
    {"busNumber": "22", "group": "Employee", "model": "Ford E 450", "year": 2024, "plate": "KOB342", "priority": "Lowest"},
    {"busNumber": "23", "group": "Employee", "model": "Ford E 450", "year": 2024, "plate": "KOB334", "priority": "Lowest"},
]


# ---------------- Crypto, Date & Security Helpers ----------------

def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    raw_salt = salt if salt is not None else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), raw_salt, PBKDF2_ITERATIONS)
    return base64.b64encode(raw_salt).decode("ascii"), base64.b64encode(dk).decode("ascii")


def verify_password(password: str, salt_b64: str, hash_b64: str) -> bool:
    try:
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(hash_b64.encode("ascii"))
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return hmac.compare_digest(actual, expected)


def hash_token(token: str, pepper: str) -> str:
    return hashlib.sha256(f"{pepper}:{token}".encode("utf-8")).hexdigest()


def detect_image_magic(data: bytes) -> tuple[str, str] | None:
    """Verify real image magic bytes (JPEG, PNG, WebP only). Reject HTML/SVG/JS/scripts."""
    if len(data) < 12:
        return None
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", "image/webp"
    return None


def get_week_key_for_date(d: dt.date | None = None) -> str:
    today = d or dt.date.today()
    monday = today - dt.timedelta(days=today.weekday())
    return monday.isoformat()


def get_quarter_key_for_date(d: dt.date | None = None) -> str:
    today = d or dt.date.today()
    q = ((today.month - 1) // 3) + 1
    return f"{today.year}-Q{q}"


def quarter_key_from_week_key(week_key: str) -> str:
    if not WEEK_KEY_RE.match(week_key):
        return get_quarter_key_for_date()
    y, m, d = (int(x) for x in week_key.split("-"))
    return get_quarter_key_for_date(dt.date(y, m, d))


def format_local_timestamp(ts: dt.datetime | None = None) -> str:
    now = ts or dt.datetime.now()
    hour = now.hour % 12 or 12
    ampm = "PM" if now.hour >= 12 else "AM"
    return f"{now.strftime('%b')} {now.day}, {now.year} · {hour}:{now.strftime('%M')} {ampm}"


def sanitize_text(value: Any, max_len: int = 200) -> str:
    text = str(value if value is not None else "").strip()
    return text[:max_len]


def is_safe_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def build_initial_shuttles() -> list[dict[str, Any]]:
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    out = []
    for idx, bus in enumerate(DEFAULT_FLEET):
        out.append({
            "id": f"bus_{bus['busNumber']}",
            "busNumber": bus["busNumber"],
            "name": f"Bus #{bus['busNumber']}",
            "group": bus["group"],
            "model": bus["model"],
            "year": bus["year"],
            "plate": bus["plate"],
            "priority": bus["priority"],
            "note": "",
            "order": idx,
            "createdAt": now_iso,
        })
    return out


# ---------------- Persistent Server Store & Auth Manager ----------------

class TrackerApp:
    """Thread-safe JSON-backed state store, auth manager, and firewall."""

    def __init__(
        self,
        data_dir: Path,
        admin_password: str,
        viewer_password: str | None = None,
        allowed_ips: set[str] | None = None,
        trust_proxy: bool = False,
        force_https_cookies: bool = False,
    ) -> None:
        self.data_dir = data_dir.resolve()
        self.uploads_dir = (self.data_dir / "uploads").resolve()
        self.db_path = (self.data_dir / "db.json").resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.uploads_dir.mkdir(parents=True, exist_ok=True)

        self.lock = threading.RLock()
        self.trust_proxy = trust_proxy
        self.force_https_cookies = force_https_cookies
        self.allowed_ips = allowed_ips or set()

        self.admin_salt, self.admin_hash = hash_password(admin_password)
        self.viewer_salt: str | None = None
        self.viewer_hash: str | None = None
        if viewer_password:
            self.viewer_salt, self.viewer_hash = hash_password(viewer_password)

        # In-memory rate limiter: ip -> {"fails": int, "locked_until": float}
        self.login_attempts: dict[str, dict[str, Any]] = {}

        self.db = self._load_db()
        self.token_pepper: str = self.db.setdefault("tokenPepper", secrets.token_hex(32))
        self._save_db()

    def _empty_db(self) -> dict[str, Any]:
        return {
            "schemaVersion": 3,
            "tokenPepper": secrets.token_hex(32),
            "shuttles": build_initial_shuttles(),
            "quarterlyRecords": [],
            "photos": [],
            "shareTokenHash": None,
            "shareCreatedAt": None,
            "sessions": {},
        }

    def _load_db(self) -> dict[str, Any]:
        if not self.db_path.exists():
            db = self._empty_db()
            self._write_atomic(db)
            return db
        try:
            with self.db_path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                raise ValueError("Invalid DB root")
        except Exception:
            backup_path = self.data_dir / f"db_corrupt_{int(time.time())}.bak"
            if self.db_path.exists():
                os.replace(self.db_path, backup_path)
            data = self._empty_db()
        data.setdefault("schemaVersion", 3)
        data.setdefault("tokenPepper", secrets.token_hex(32))
        data.setdefault("shuttles", build_initial_shuttles())
        data.setdefault("quarterlyRecords", [])
        data.setdefault("photos", [])
        data.setdefault("shareTokenHash", None)
        data.setdefault("shareCreatedAt", None)
        data.setdefault("sessions", {})
        return data

    def _write_atomic(self, payload: dict[str, Any]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp_db_", suffix=".json", dir=str(self.data_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
            os.replace(tmp_name, self.db_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def _save_db(self) -> None:
        self._write_atomic(self.db)

    # -------- Firewall & Rate Limit --------

    def check_ip_allowed(self, ip: str) -> bool:
        if not self.allowed_ips:
            return True
        return ip in self.allowed_ips

    def check_rate_limit(self, ip: str) -> tuple[bool, int]:
        now = time.time()
        with self.lock:
            entry = self.login_attempts.get(ip)
            if not entry:
                return True, 0
            locked_until = float(entry.get("locked_until", 0))
            if locked_until > now:
                return False, int(locked_until - now) + 1
            if locked_until > 0 and locked_until <= now:
                self.login_attempts.pop(ip, None)
            return True, 0

    def record_failed_login(self, ip: str) -> tuple[int, int]:
        now = time.time()
        with self.lock:
            entry = self.login_attempts.setdefault(ip, {"fails": 0, "locked_until": 0.0})
            entry["fails"] += 1
            if entry["fails"] >= LOCKOUT_MAX_ATTEMPTS:
                entry["locked_until"] = now + LOCKOUT_WINDOW_SECONDS
                return entry["fails"], LOCKOUT_WINDOW_SECONDS
            return entry["fails"], 0

    def clear_failed_logins(self, ip: str) -> None:
        with self.lock:
            self.login_attempts.pop(ip, None)

    # -------- Auth & Sessions --------

    def verify_login_password(self, password: str) -> str | None:
        if not isinstance(password, str) or not password:
            return None
        if verify_password(password, self.admin_salt, self.admin_hash):
            return "admin"
        if self.viewer_salt and self.viewer_hash:
            if verify_password(password, self.viewer_salt, self.viewer_hash):
                return "viewer"
        return None

    def create_session(self, role: str, via_share_hash: str | None = None) -> str:
        raw_token = secrets.token_urlsafe(32)
        token_digest = hash_token(raw_token, self.token_pepper)
        now = time.time()
        with self.lock:
            self._prune_expired_sessions_locked(now)
            self.db["sessions"][token_digest] = {
                "role": role,
                "createdAt": now,
                "expiresAt": now + SESSION_TTL_SECONDS,
                "shareTokenHash": via_share_hash,
            }
            self._save_db()
        return raw_token

    def _prune_expired_sessions_locked(self, now: float) -> None:
        expired = [k for k, v in self.db["sessions"].items() if float(v.get("expiresAt", 0)) <= now]
        for k in expired:
            self.db["sessions"].pop(k, None)

    def get_session(self, raw_token: str | None) -> dict[str, Any] | None:
        if not raw_token or not SAFE_TOKEN_RE.match(raw_token):
            return None
        token_digest = hash_token(raw_token, self.token_pepper)
        now = time.time()
        with self.lock:
            sess = self.db["sessions"].get(token_digest)
            if not sess:
                return None
            if float(sess.get("expiresAt", 0)) <= now:
                self.db["sessions"].pop(token_digest, None)
                self._save_db()
                return None
            share_hash = sess.get("shareTokenHash")
            if share_hash and not hmac.compare_digest(share_hash, str(self.db.get("shareTokenHash") or "")):
                self.db["sessions"].pop(token_digest, None)
                self._save_db()
                return None
            if float(sess["expiresAt"]) - now < SESSION_TTL_SECONDS - 3600:
                sess["expiresAt"] = now + SESSION_TTL_SECONDS
                self._save_db()
            return {"role": sess["role"], "tokenDigest": token_digest}

    def revoke_session(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        token_digest = hash_token(raw_token, self.token_pepper)
        with self.lock:
            if token_digest in self.db["sessions"]:
                self.db["sessions"].pop(token_digest, None)
                self._save_db()

    def create_share_link(self) -> str:
        raw_token = secrets.token_urlsafe(24)
        token_digest = hash_token(raw_token, self.token_pepper)
        with self.lock:
            old_hash = self.db.get("shareTokenHash")
            if old_hash:
                self._revoke_sessions_for_share_locked(old_hash)
            self.db["shareTokenHash"] = token_digest
            self.db["shareCreatedAt"] = dt.datetime.now(dt.timezone.utc).isoformat()
            self._save_db()
        return raw_token

    def verify_share_token(self, raw_token: str) -> str | None:
        if not raw_token or not SAFE_TOKEN_RE.match(raw_token):
            return None
        with self.lock:
            active_hash = self.db.get("shareTokenHash")
            if not active_hash:
                return None
            candidate_hash = hash_token(raw_token, self.token_pepper)
            if hmac.compare_digest(candidate_hash, active_hash):
                return active_hash
            return None

    def revoke_share_link(self) -> None:
        with self.lock:
            old_hash = self.db.get("shareTokenHash")
            self.db["shareTokenHash"] = None
            self.db["shareCreatedAt"] = None
            if old_hash:
                self._revoke_sessions_for_share_locked(old_hash)
            self._save_db()

    def _revoke_sessions_for_share_locked(self, share_hash: str) -> None:
        to_remove = [
            k for k, v in self.db["sessions"].items()
            if v.get("shareTokenHash") == share_hash
        ]
        for k in to_remove:
            self.db["sessions"].pop(k, None)

    # -------- Quarter + Weekly Totals & Domain Operations --------

    def compute_quarter_totals(self, quarter_key: str) -> dict[str, int]:
        shuttle_ids = {s["id"] for s in self.db["shuttles"]}
        done_ids = {
            r["shuttleId"]
            for r in self.db["quarterlyRecords"]
            if r.get("quarterKey") == quarter_key and r.get("done")
        }
        completed = sum(1 for sid in shuttle_ids if sid in done_ids)
        remaining = len(shuttle_ids) - completed
        total_photos = sum(
            1 for p in self.db["photos"]
            if p.get("quarterKey") == quarter_key and p.get("shuttleId") in shuttle_ids
        )
        pct = 0 if len(shuttle_ids) == 0 else round((completed / len(shuttle_ids)) * 100)
        return {
            "completed": completed,
            "remaining": remaining,
            "totalShuttles": len(shuttle_ids),
            "totalPhotos": total_photos,
            "percentDone": pct,
        }

    def compute_week_totals(self, quarter_key: str, week_key: str) -> dict[str, int]:
        shuttle_ids = {s["id"] for s in self.db["shuttles"]}
        done_this_week = {
            r["shuttleId"]
            for r in self.db["quarterlyRecords"]
            if r.get("quarterKey") == quarter_key
            and r.get("done")
            and r.get("completedWeekKey") == week_key
        }
        completed = sum(1 for sid in shuttle_ids if sid in done_this_week)
        remaining = len(shuttle_ids) - completed
        photos_this_week = sum(
            1 for p in self.db["photos"]
            if p.get("quarterKey") == quarter_key
            and p.get("weekKey") == week_key
            and p.get("shuttleId") in shuttle_ids
        )
        return {
            "completed": completed,
            "remaining": remaining,
            "totalShuttles": len(shuttle_ids),
            "totalPhotos": photos_this_week,
        }

    def get_state_snapshot(self, quarter_key: str, week_key: str, role: str) -> dict[str, Any]:
        with self.lock:
            shuttles = sorted(
                self.db["shuttles"],
                key=lambda s: (
                    0 if s.get("group") == "Longterm" else (1 if s.get("group") == "Employee" else 2),
                    int(s.get("order", 0)),
                    str(s.get("name", "")),
                ),
            )
            records = [r for r in self.db["quarterlyRecords"] if r.get("quarterKey") == quarter_key]
            photos = [
                {
                    "id": p["id"],
                    "quarterKey": p.get("quarterKey", quarter_key),
                    "weekKey": p.get("weekKey", week_key),
                    "shuttleId": p["shuttleId"],
                    "takenAt": p["takenAt"],
                    "takenLabel": p["takenLabel"],
                    "comment": p.get("comment", ""),
                    "sizeKB": p.get("sizeKB", 0),
                    "url": f"/api/photos/{p['id']}",
                }
                for p in self.db["photos"]
                if p.get("quarterKey") == quarter_key
            ]
            photos.sort(key=lambda p: p["takenAt"], reverse=True)
            return {
                "ok": True,
                "role": role,
                "quarterKey": quarter_key,
                "weekKey": week_key,
                "shuttles": shuttles,
                "quarterlyRecords": records,
                "photos": photos,
                "quarterTotals": self.compute_quarter_totals(quarter_key),
                "weekTotals": self.compute_week_totals(quarter_key, week_key),
                "shareActive": bool(self.db.get("shareTokenHash")) if role == "admin" else False,
                "shareCreatedAt": self.db.get("shareCreatedAt") if role == "admin" else None,
            }

    def add_shuttle(self, payload: dict[str, Any]) -> tuple[bool, Any]:
        bus_num = sanitize_text(payload.get("busNumber"), 20)
        name = sanitize_text(payload.get("name"), 80) or (f"Bus #{bus_num}" if bus_num else "")
        if not name:
            return False, "Shuttle name or Bus # is required."
        group = sanitize_text(payload.get("group") or "Longterm", 24)
        if group not in VALID_GROUPS:
            group = "Longterm"
        priority = sanitize_text(payload.get("priority") or "Lowest", 20)
        if priority not in VALID_PRIORITIES:
            priority = "Lowest"
        model = sanitize_text(payload.get("model"), 40)
        plate = sanitize_text(payload.get("plate"), 24)
        note = sanitize_text(payload.get("note"), 240)
        raw_year = payload.get("year")
        year: int | str = ""
        if str(raw_year or "").isdigit():
            y = int(raw_year)
            if 1990 <= y <= 2100:
                year = y

        with self.lock:
            lower = name.lower()
            if any(str(s.get("name", "")).lower() == lower for s in self.db["shuttles"]):
                return False, "A shuttle with that name already exists."
            max_order = max((int(s.get("order", 0)) for s in self.db["shuttles"]), default=-1)
            item = {
                "id": f"shuttle_{uuid.uuid4().hex[:12]}",
                "busNumber": bus_num or name.replace("Bus #", ""),
                "name": name,
                "group": group,
                "model": model,
                "year": year,
                "plate": plate,
                "priority": priority,
                "note": note,
                "order": max_order + 1,
                "createdAt": dt.datetime.now(dt.timezone.utc).isoformat(),
            }
            self.db["shuttles"].append(item)
            self._save_db()
            return True, item

    def update_shuttle(self, shuttle_id: str, payload: dict[str, Any]) -> tuple[bool, Any]:
        with self.lock:
            target = next((s for s in self.db["shuttles"] if s["id"] == shuttle_id), None)
            if not target:
                return False, "Shuttle not found."
            if "name" in payload:
                name = sanitize_text(payload["name"], 80)
                if name:
                    target["name"] = name
            if "busNumber" in payload:
                target["busNumber"] = sanitize_text(payload["busNumber"], 20)
            if "group" in payload and payload["group"] in VALID_GROUPS:
                target["group"] = payload["group"]
            if "model" in payload:
                target["model"] = sanitize_text(payload["model"], 40)
            if "year" in payload:
                raw_year = payload["year"]
                if str(raw_year or "").isdigit() and 1990 <= int(raw_year) <= 2100:
                    target["year"] = int(raw_year)
                elif raw_year == "":
                    target["year"] = ""
            if "plate" in payload:
                target["plate"] = sanitize_text(payload["plate"], 24)
            if "priority" in payload and payload["priority"] in VALID_PRIORITIES:
                target["priority"] = payload["priority"]
            if "note" in payload:
                target["note"] = sanitize_text(payload["note"], 240)
            self._save_db()
            return True, target

    def delete_shuttle(self, shuttle_id: str) -> bool:
        with self.lock:
            before = len(self.db["shuttles"])
            self.db["shuttles"] = [s for s in self.db["shuttles"] if s["id"] != shuttle_id]
            if len(self.db["shuttles"]) == before:
                return False
            self._save_db()
            return True

    def bulk_paste(self, raw_text: str, mode: str, group: str) -> tuple[bool, dict[str, Any]]:
        if group not in VALID_GROUPS:
            group = "Longterm"
        lines = str(raw_text or "").splitlines()
        with self.lock:
            existing_names = (
                {str(s.get("name", "")).strip().lower() for s in self.db["shuttles"]}
                if mode == "add"
                else set()
            )
            added_names: list[str] = []
            skipped_dup = 0
            for line in lines:
                cleaned = " ".join(line.split()).strip()
                if not cleaned:
                    continue
                key = cleaned.lower()
                if key in existing_names:
                    skipped_dup += 1
                    continue
                existing_names.add(key)
                added_names.append(cleaned[:80])

            if not added_names:
                return False, {"error": "No new unique shuttles found."}

            now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
            if mode == "replace":
                self.db["shuttles"] = [
                    {
                        "id": f"shuttle_{uuid.uuid4().hex[:12]}",
                        "busNumber": name.replace("Bus #", "")[:20],
                        "name": name,
                        "group": group,
                        "model": "",
                        "year": "",
                        "plate": "",
                        "priority": "Lowest",
                        "note": "",
                        "order": idx,
                        "createdAt": now_iso,
                    }
                    for idx, name in enumerate(added_names)
                ]
            else:
                start_order = max((int(s.get("order", 0)) for s in self.db["shuttles"]), default=-1) + 1
                for i, name in enumerate(added_names):
                    self.db["shuttles"].append({
                        "id": f"shuttle_{uuid.uuid4().hex[:12]}",
                        "busNumber": name.replace("Bus #", "")[:20],
                        "name": name,
                        "group": group,
                        "model": "",
                        "year": "",
                        "plate": "",
                        "priority": "Lowest",
                        "note": "",
                        "order": start_order + i,
                        "createdAt": now_iso,
                    })
            self._save_db()
            return True, {"addedCount": len(added_names), "skippedDuplicate": skipped_dup}

    def toggle_shuttle(self, quarter_key: str, week_key: str, shuttle_id: str) -> tuple[bool, Any]:
        if not QUARTER_KEY_RE.match(quarter_key):
            return False, "Invalid quarterKey (expected YYYY-Q1..Q4)."
        if not WEEK_KEY_RE.match(week_key):
            week_key = get_week_key_for_date()
        with self.lock:
            if not any(s["id"] == shuttle_id for s in self.db["shuttles"]):
                return False, "Shuttle not found."
            rec_id = f"{quarter_key}__{shuttle_id}"
            now = dt.datetime.now()
            existing = next((r for r in self.db["quarterlyRecords"] if r["id"] == rec_id), None)
            new_done = not bool(existing and existing.get("done"))
            updated = {
                "id": rec_id,
                "quarterKey": quarter_key,
                "shuttleId": shuttle_id,
                "done": new_done,
                "completedWeekKey": week_key if new_done else None,
                "completedAt": now.astimezone(dt.timezone.utc).isoformat() if new_done else None,
                "completedLabel": format_local_timestamp(now) if new_done else None,
                "updatedAt": now.astimezone(dt.timezone.utc).isoformat(),
            }
            if existing:
                idx = self.db["quarterlyRecords"].index(existing)
                self.db["quarterlyRecords"][idx] = updated
            else:
                self.db["quarterlyRecords"].append(updated)
            self._save_db()
            return True, {
                "record": updated,
                "quarterTotals": self.compute_quarter_totals(quarter_key),
                "weekTotals": self.compute_week_totals(quarter_key, week_key),
            }

    def save_photo(
        self,
        quarter_key: str,
        week_key: str,
        shuttle_id: str,
        raw_bytes: bytes,
        comment: str = "",
    ) -> tuple[bool, Any]:
        if not QUARTER_KEY_RE.match(quarter_key):
            return False, "Invalid quarterKey."
        if not WEEK_KEY_RE.match(week_key):
            week_key = get_week_key_for_date()
        if len(raw_bytes) == 0 or len(raw_bytes) > MAX_UPLOAD_BYTES:
            return False, "Photo exceeds 8 MB limit or is empty."
        magic = detect_image_magic(raw_bytes)
        if not magic:
            return False, "Invalid image format. Only real JPEG, PNG, or WebP photos are allowed."
        ext, mime_type = magic

        with self.lock:
            if not any(s["id"] == shuttle_id for s in self.db["shuttles"]):
                return False, "Shuttle not found."
            photo_id = uuid.uuid4().hex
            filename = f"{photo_id}.{ext}"
            dest = (self.uploads_dir / filename).resolve()
            if not is_safe_subpath(dest, self.uploads_dir):
                return False, "Invalid upload path."
            dest.write_bytes(raw_bytes)

            now = dt.datetime.now()
            entry = {
                "id": photo_id,
                "quarterKey": quarter_key,
                "weekKey": week_key,
                "shuttleId": shuttle_id,
                "filename": filename,
                "mimeType": mime_type,
                "sizeKB": max(1, round(len(raw_bytes) / 1024)),
                "takenAt": now.astimezone(dt.timezone.utc).isoformat(),
                "takenLabel": format_local_timestamp(now),
                "comment": sanitize_text(comment, 1000),
            }
            self.db["photos"].append(entry)
            self._save_db()
            return True, {
                "id": entry["id"],
                "quarterKey": entry["quarterKey"],
                "weekKey": entry["weekKey"],
                "shuttleId": entry["shuttleId"],
                "takenAt": entry["takenAt"],
                "takenLabel": entry["takenLabel"],
                "comment": entry["comment"],
                "sizeKB": entry["sizeKB"],
                "url": f"/api/photos/{entry['id']}",
            }

    def update_photo_comment(self, photo_id: str, comment: str) -> tuple[bool, Any]:
        if not PHOTO_ID_RE.match(photo_id):
            return False, "Invalid photo ID."
        with self.lock:
            photo = next((p for p in self.db["photos"] if p["id"] == photo_id), None)
            if not photo:
                return False, "Photo not found."
            photo["comment"] = sanitize_text(comment, 1000)
            photo["updatedAt"] = dt.datetime.now(dt.timezone.utc).isoformat()
            self._save_db()
            return True, {"id": photo_id, "comment": photo["comment"]}

    def delete_photo(self, photo_id: str) -> bool:
        if not PHOTO_ID_RE.match(photo_id):
            return False
        with self.lock:
            photo = next((p for p in self.db["photos"] if p["id"] == photo_id), None)
            if not photo:
                return False
            self.db["photos"] = [p for p in self.db["photos"] if p["id"] != photo_id]
            target = (self.uploads_dir / str(photo.get("filename", ""))).resolve()
            if is_safe_subpath(target, self.uploads_dir) and target.is_file():
                try:
                    target.unlink()
                except OSError:
                    pass
            self._save_db()
            return True

    def get_photo_file(self, photo_id: str) -> tuple[Path, str] | None:
        if not PHOTO_ID_RE.match(photo_id):
            return None
        with self.lock:
            photo = next((p for p in self.db["photos"] if p["id"] == photo_id), None)
            if not photo:
                return None
            filename = str(photo.get("filename", ""))
            if not filename or "/" in filename or "\\" in filename or ".." in filename:
                return None
            target = (self.uploads_dir / filename).resolve()
            if not is_safe_subpath(target, self.uploads_dir) or not target.is_file():
                return None
            return target, str(photo.get("mimeType", "application/octet-stream"))

    def export_full_backup(self) -> dict[str, Any]:
        with self.lock:
            photos_out = []
            for p in self.db["photos"]:
                item = dict(p)
                target = (self.uploads_dir / str(p.get("filename", ""))).resolve()
                if is_safe_subpath(target, self.uploads_dir) and target.is_file():
                    b64 = base64.b64encode(target.read_bytes()).decode("ascii")
                    item["dataUrl"] = f"data:{p.get('mimeType', 'image/jpeg')};base64,{b64}"
                photos_out.append(item)
            return {
                "app": "Vohnt — CVG Bus Shuttle Interior Cleaning Tracker",
                "schemaVersion": 3,
                "exportedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
                "shuttles": self.db["shuttles"],
                "quarterlyRecords": self.db["quarterlyRecords"],
                "photos": photos_out,
            }

    def import_full_backup(self, payload: Any) -> tuple[bool, str]:
        if not isinstance(payload, dict):
            return False, "Backup must be a JSON object."
        records_key = "quarterlyRecords" if "quarterlyRecords" in payload else "weeklyRecords"
        for key in ("shuttles", records_key, "photos"):
            if not isinstance(payload.get(key), list):
                return False, f"Backup missing list field: {key}"

        with self.lock:
            new_photos: list[dict[str, Any]] = []
            for p in payload["photos"]:
                if not isinstance(p, dict):
                    continue
                data_url = p.get("dataUrl", "")
                if isinstance(data_url, str) and data_url.startswith("data:") and ";base64," in data_url:
                    try:
                        raw_b64 = data_url.split(";base64,", 1)[1]
                        raw_bytes = base64.b64decode(raw_b64)
                    except Exception:
                        continue
                    magic = detect_image_magic(raw_bytes)
                    if not magic or len(raw_bytes) > MAX_UPLOAD_BYTES:
                        continue
                    ext, mime = magic
                    photo_id = uuid.uuid4().hex
                    fname = f"{photo_id}.{ext}"
                    dest = (self.uploads_dir / fname).resolve()
                    if is_safe_subpath(dest, self.uploads_dir):
                        dest.write_bytes(raw_bytes)
                        wk = sanitize_text(p.get("weekKey"), 10) or get_week_key_for_date()
                        qk = sanitize_text(p.get("quarterKey"), 7) or quarter_key_from_week_key(wk)
                        new_photos.append({
                            "id": photo_id,
                            "quarterKey": qk,
                            "weekKey": wk,
                            "shuttleId": sanitize_text(p.get("shuttleId"), 64),
                            "filename": fname,
                            "mimeType": mime,
                            "sizeKB": max(1, round(len(raw_bytes) / 1024)),
                            "takenAt": sanitize_text(p.get("takenAt"), 40),
                            "takenLabel": sanitize_text(p.get("takenLabel"), 40),
                            "comment": sanitize_text(p.get("comment"), 1000),
                        })

            self.db["shuttles"] = payload["shuttles"]
            self.db["quarterlyRecords"] = payload[records_key]
            self.db["photos"] = new_photos
            self._save_db()
        return True, f"Restored {len(payload['shuttles'])} shuttles and {len(new_photos)} photos."


# ---------------- HTTP Handler & Security Firewall ----------------

class TrackerRequestHandler(BaseHTTPRequestHandler):
    app: TrackerApp

    def log_message(self, format: str, *args: Any) -> None:
        msg = format % args
        if "/share/" in msg:
            msg = re.sub(r"/share/[A-Za-z0-9_-]+", "/share/[REDACTED]", msg)
        print(f"[{self.log_date_time_string()}] {self.client_address[0]} {msg}")

    def _client_ip(self) -> str:
        if self.app.trust_proxy:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",", 1)[0].strip()
        return self.client_address[0]

    def _is_https(self) -> bool:
        if self.app.force_https_cookies:
            return True
        return self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def _add_security_headers(self, no_store: bool = False) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; "
            "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(self), geolocation=(), microphone=()")
        if no_store:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")

    def _send_json(
        self,
        code: int,
        data: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers(no_store=True)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _set_session_cookie_header(self, token: str, clear: bool = False) -> str:
        parts = [f"{SESSION_COOKIE_NAME}={'deleted' if clear else token}", "Path=/", "HttpOnly", "SameSite=Strict"]
        parts.append("Max-Age=0" if clear else f"Max-Age={SESSION_TTL_SECONDS}")
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _get_cookie_token(self) -> str | None:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else None

    def _require_ip_allowed(self) -> bool:
        if not self.app.check_ip_allowed(self._client_ip()):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Access blocked by IP firewall."})
            return False
        return True

    def _require_session(self, admin_only: bool = False) -> dict[str, Any] | None:
        sess = self.app.get_session(self._get_cookie_token())
        if not sess:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Authentication required."})
            return None
        if admin_only and sess["role"] != "admin":
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Read-only viewer access cannot modify data."})
            return None
        return sess

    def _read_json_body(self, max_bytes: int = MAX_JSON_BYTES) -> tuple[bool, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len or not raw_len.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Missing Content-Length header."})
            return False, None
        length = int(raw_len)
        if length <= 0 or length > max_bytes:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Request body too large."})
            return False, None
        raw = self.rfile.read(length)
        try:
            return True, json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid JSON body."})
            return False, None

    # -------- Routing --------

    def do_GET(self) -> None:
        if not self._require_ip_allowed():
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if ".." in path or "\\" in path or "\x00" in path:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden path."})
            return

        # Minimal unauthenticated Railway healthcheck
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        # Share link redemption -> creates read-only Viewer session cookie
        if path.startswith("/share/"):
            token = path[len("/share/"):].strip("/")
            share_hash = self.app.verify_share_token(token)
            if not share_hash:
                body = (
                    b"<!doctype html><html><body style='font-family:sans-serif;background:#0f172a;color:#f8fafc;padding:40px;text-align:center'>"
                    b"<h2>Share link invalid or revoked</h2><p>Ask the owner for a fresh link or sign in with a password.</p>"
                    b"<a href='/' style='color:#38bdf8'>Go to Tracker Login</a></body></html>"
                )
                self.send_response(HTTPStatus.UNAUTHORIZED)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self._add_security_headers(no_store=True)
                self.end_headers()
                self.wfile.write(body)
                return
            sess_token = self.app.create_session("viewer", via_share_hash=share_hash)
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", self._set_session_cookie_header(sess_token))
            self._add_security_headers(no_store=True)
            self.end_headers()
            return

        # Strict public static file allowlist
        if path in STATIC_ALLOWLIST:
            fname, mime = STATIC_ALLOWLIST[path]
            target = (APP_DIR / fname).resolve()
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
                return
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self._add_security_headers(no_store=(fname == "index.html"))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/session":
            sess = self.app.get_session(self._get_cookie_token())
            if not sess:
                self._send_json(HTTPStatus.OK, {"ok": True, "authenticated": False, "role": None})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "authenticated": True, "role": sess["role"]})
            return

        if path == "/api/state":
            sess = self._require_session(admin_only=False)
            if not sess:
                return
            qs = parse_qs(parsed.query)
            week_key = qs.get("week", [get_week_key_for_date()])[0]
            if not WEEK_KEY_RE.match(week_key):
                week_key = get_week_key_for_date()
            quarter_key = qs.get("quarter", [get_quarter_key_for_date()])[0]
            if not QUARTER_KEY_RE.match(quarter_key):
                quarter_key = get_quarter_key_for_date()
            self._send_json(HTTPStatus.OK, self.app.get_state_snapshot(quarter_key, week_key, sess["role"]))
            return

        if path == "/api/export/json":
            sess = self._require_session(admin_only=True)
            if not sess:
                return
            backup = self.app.export_full_backup()
            body = json.dumps(backup, indent=2).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="cvg_shuttle_backup_{get_quarter_key_for_date()}.json"')
            self.send_header("Content-Length", str(len(body)))
            self._add_security_headers(no_store=True)
            self.end_headers()
            self.wfile.write(body)
            return

        if path.startswith("/api/photos/"):
            sess = self._require_session(admin_only=False)
            if not sess:
                return
            photo_id = path[len("/api/photos/"):].strip()
            found = self.app.get_photo_file(photo_id)
            if not found:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Photo not found."})
                return
            file_path, mime = found
            data = file_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self._add_security_headers(no_store=True)
            self.end_headers()
            self.wfile.write(data)
            return

        if path.startswith("/api/"):
            self._require_session(admin_only=False)
            return

        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Access denied."})

    def do_POST(self) -> None:
        if not self._require_ip_allowed():
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if ".." in path or "\\" in path:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden path."})
            return

        if path == "/api/login":
            ip = self._client_ip()
            allowed, retry_after = self.app.check_rate_limit(ip)
            if not allowed:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"ok": False, "error": f"Too many failed attempts. Locked for {retry_after}s."},
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return
            ok, data = self._read_json_body()
            if not ok:
                return
            password = data.get("password", "") if isinstance(data, dict) else ""
            role = self.app.verify_login_password(password)
            if not role:
                fails, lock_secs = self.app.record_failed_login(ip)
                if lock_secs > 0:
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"ok": False, "error": "Too many failed attempts. Locked for 10 minutes."},
                        extra_headers={"Retry-After": str(lock_secs)},
                    )
                    return
                remaining = max(0, LOCKOUT_MAX_ATTEMPTS - fails)
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": f"Incorrect password. {remaining} attempt(s) left before lockout."},
                )
                return
            self.app.clear_failed_logins(ip)
            token = self.app.create_session(role)
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "role": role},
                extra_headers={"Set-Cookie": self._set_session_cookie_header(token)},
            )
            return

        if path == "/api/logout":
            self.app.revoke_session(self._get_cookie_token())
            self._send_json(
                HTTPStatus.OK,
                {"ok": True},
                extra_headers={"Set-Cookie": self._set_session_cookie_header("", clear=True)},
            )
            return

        if path == "/api/toggle":
            sess = self._require_session(admin_only=True)
            if not sess:
                return
            ok, data = self._read_json_body()
            if not ok:
                return
            qk = str(data.get("quarterKey", "")) or get_quarter_key_for_date()
            wk = str(data.get("weekKey", "")) or get_week_key_for_date()
            success, result = self.app.toggle_shuttle(qk, wk, str(data.get("shuttleId", "")))
            if not success:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(result)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, **result})
            return

        if path == "/api/shuttles":
            sess = self._require_session(admin_only=True)
            if not sess:
                return
            ok, data = self._read_json_body()
            if not ok:
                return
            success, result = self.app.add_shuttle(data if isinstance(data, dict) else {})
            if not success:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(result)})
                return
            self._send_json(HTTPStatus.CREATED, {"ok": True, "shuttle": result})
            return

        if path == "/api/shuttles/bulk":
            sess = self._require_session(admin_only=True)
            if not sess:
                return
            ok, data = self._read_json_body()
            if not ok:
                return
            mode = "replace" if data.get("mode") == "replace" else "add"
            group = str(data.get("group") or "Longterm")
            success, result = self.app.bulk_paste(str(data.get("text", "")), mode, group)
            if not success:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": result.get("error", "Bulk paste failed.")})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, **result})
            return

        if path == "/api/photos":
            sess = self._require_session(admin_only=True)
            if not sess:
                return
            ok, data = self._read_json_body(max_bytes=12 * 1024 * 1024)
            if not ok:
                return
            if not isinstance(data, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid photo payload."})
                return
            data_url = str(data.get("dataUrl", ""))
            if not data_url.startswith("data:") or ";base64," not in data_url:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid image data."})
                return
            try:
                raw_bytes = base64.b64decode(data_url.split(";base64,", 1)[1], validate=True)
            except Exception:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Corrupt base64 image data."})
                return
            qk = str(data.get("quarterKey", "")) or get_quarter_key_for_date()
            wk = str(data.get("weekKey", "")) or get_week_key_for_date()
            success, result = self.app.save_photo(
                qk, wk, str(data.get("shuttleId", "")), raw_bytes, str(data.get("comment", ""))
            )
            if not success:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(result)})
                return
            self._send_json(HTTPStatus.CREATED, {"ok": True, "photo": result})
            return

        if path == "/api/share":
            sess = self._require_session(admin_only=True)
            if not sess:
                return
            token = self.app.create_share_link()
            self._send_json(HTTPStatus.OK, {"ok": True, "sharePath": f"/share/{token}"})
            return

        if path == "/api/import":
            sess = self._require_session(admin_only=True)
            if not sess:
                return
            ok, data = self._read_json_body(max_bytes=MAX_IMPORT_BYTES)
            if not ok:
                return
            success, msg = self.app.import_full_backup(data)
            if not success:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": msg})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "message": msg})
            return

        if path.startswith("/api/"):
            if not self._require_session(admin_only=True):
                return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_PATCH(self) -> None:
        if not self._require_ip_allowed():
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        sess = self._require_session(admin_only=True)
        if not sess:
            return
        ok, data = self._read_json_body()
        if not ok:
            return

        if path.startswith("/api/shuttles/"):
            shuttle_id = path[len("/api/shuttles/"):].strip()
            success, result = self.app.update_shuttle(shuttle_id, data if isinstance(data, dict) else {})
            if not success:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(result)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "shuttle": result})
            return

        if path.startswith("/api/photos/"):
            photo_id = path[len("/api/photos/"):].strip()
            success, result = self.app.update_photo_comment(photo_id, str(data.get("comment", "")))
            if not success:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(result)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, **result})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_DELETE(self) -> None:
        if not self._require_ip_allowed():
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        sess = self._require_session(admin_only=True)
        if not sess:
            return

        if path == "/api/share":
            self.app.revoke_share_link()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path.startswith("/api/shuttles/"):
            shuttle_id = path[len("/api/shuttles/"):].strip()
            if not self.app.delete_shuttle(shuttle_id):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Shuttle not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path.startswith("/api/photos/"):
            photo_id = path[len("/api/photos/"):].strip()
            if not self.app.delete_photo(photo_id):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Photo not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})


def make_server(host: str, port: int, app: TrackerApp) -> ThreadingHTTPServer:
    handler_cls = type("BoundTrackerHandler", (TrackerRequestHandler,), {"app": app})
    return ThreadingHTTPServer((host, port), handler_cls)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Vohnt CVG Shuttle Detailing Tracker secure server")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1"))
    parser.add_argument("--lan", action="store_true", help="Bind to 0.0.0.0 for local Wi-Fi phone testing")
    return parser.parse_args()


def main() -> None:
    mimetypes.add_type("application/javascript", ".js")
    args = parse_args()
    host = "0.0.0.0" if args.lan else args.host

    admin_pw = os.environ.get("ADMIN_PASSWORD", "").strip()
    viewer_pw = os.environ.get("VIEWER_PASSWORD", "").strip() or None
    if not admin_pw:
        if os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("REQUIRE_ENV_PASSWORD", "").lower() == "true":
            raise SystemExit(
                "ERROR: ADMIN_PASSWORD environment variable is required. "
                "Set ADMIN_PASSWORD in your Railway Variables before starting the server."
            )
        admin_pw = secrets.token_urlsafe(12)
        print("=" * 64)
        print("NO ADMIN_PASSWORD env var found — generated temporary password:")
        print(f"  ADMIN PASSWORD: {admin_pw}")
        print("Set ADMIN_PASSWORD in your environment for a permanent password.")
        print("=" * 64)

    allowed_ips_raw = os.environ.get("ALLOWED_IPS", "").strip()
    allowed_ips = {ip.strip() for ip in allowed_ips_raw.split(",") if ip.strip()} if allowed_ips_raw else set()
    trust_proxy = os.environ.get("TRUST_PROXY", "true" if os.environ.get("RAILWAY_ENVIRONMENT") else "false").lower() == "true"
    force_https = os.environ.get("FORCE_HTTPS_COOKIES", "false").lower() == "true"

    app = TrackerApp(
        data_dir=DATA_DIR,
        admin_password=admin_pw,
        viewer_password=viewer_pw,
        allowed_ips=allowed_ips,
        trust_proxy=trust_proxy,
        force_https_cookies=force_https,
    )
    server = make_server(host, args.port, app)
    print(f"Vohnt CVG Shuttle Tracker running on http://{host}:{args.port}")
    print(f"Data directory: {DATA_DIR}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped cleanly.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
