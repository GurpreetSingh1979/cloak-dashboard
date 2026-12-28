import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "cloakpulse.db"
SECRET_KEY = os.environ.get("APP_SECRET_KEY", "cloaker-live-dash-secret-2026")


def get_conn() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected = stored_hash.split("$", 1)
        return hmac.compare_digest(hash_password(password, salt).split("$", 1)[1], expected)
    except ValueError:
        return False


def create_token(user_id: int, email: str, role: str) -> str:
    payload = f"{user_id}:{email}:{role}"
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_token(token: str) -> dict | None:
    if not token or token.count(":") != 3:
        return None
    uid_str, email, role, sig = token.split(":", 3)
    payload = f"{uid_str}:{email}:{role}"
    expected = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        return {"id": int(uid_str), "email": email, "role": role}
    except ValueError:
        return None


def init_db() -> None:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            company TEXT DEFAULT '',
            plan TEXT DEFAULT '1 Month ($49)',
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'client',
            status TEXT NOT NULL DEFAULT 'pending',
            expires_at TEXT DEFAULT '',
            allowed_countries TEXT DEFAULT '',
            last_login_at TEXT DEFAULT '',
            last_logout_at TEXT DEFAULT '',
            is_online INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)

    # Migrate existing DBs missing columns
    cols = [r[1] for r in cur.execute("PRAGMA table_info(users)").fetchall()]
    if "status" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")
    if "plan" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN plan TEXT DEFAULT '1 Month ($49)'")
    if "expires_at" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN expires_at TEXT DEFAULT ''")
    if "allowed_countries" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN allowed_countries TEXT DEFAULT ''")
    if "last_login_at" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT DEFAULT ''")
    if "last_logout_at" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN last_logout_at TEXT DEFAULT ''")
    if "is_online" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN is_online INTEGER DEFAULT 0")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS leads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            channel TEXT DEFAULT '',
            contact TEXT DEFAULT '',
            source_url TEXT UNIQUE NOT NULL,
            snippet TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'new',
            created_at TEXT NOT NULL
        )
    """)

    # Seed default admin account if no users exist
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO users (name, email, company, password_hash, role, status, created_at) VALUES (?, ?, ?, ?, ?, 'active', ?)",
            (
                "Admin",
                "admin@cloakpulse.io",
                "CloakPulse HQ",
                hash_password(os.environ.get("ADMIN_PASSWORD", "admin123")),
                "admin",
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
    else:
        cur.execute("UPDATE users SET status = 'active' WHERE role = 'admin'")
        env_admin_pw = os.environ.get("ADMIN_PASSWORD", "").strip()
        if env_admin_pw:
            cur.execute("UPDATE users SET password_hash = ? WHERE role = 'admin'", (hash_password(env_admin_pw),))
    conn.commit()
    conn.close()
