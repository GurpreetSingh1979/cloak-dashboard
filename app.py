import csv
import json
import os
import random
import re
import shutil
import smtplib
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from pydantic import BaseModel

IST = timezone(timedelta(hours=5, minutes=30))


def now_ist_str() -> str:
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")
from pydantic import BaseModel

from db import create_token, get_conn, hash_password, init_db, verify_password, verify_token

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
TENANTS_DIR = DATA_DIR / "tenants"
STATIC_DIR = BASE_DIR / "static"
SEED_RULES_FILE = DATA_DIR / "blocked_rules.json"
SEED_LOG_FILE = DATA_DIR / "traffic_log.csv"

app = FastAPI(title="CloakPulse Live Dashboard")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    TENANTS_DIR.mkdir(parents=True, exist_ok=True)


# ---------- Auth ----------
def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Sign in required")
    token = authorization.split(" ", 1)[1].strip()
    user = verify_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return user


class SignUpPayload(BaseModel):
    name: str
    email: str
    company: str = ""
    plan: str = "1 Month ($49)"
    password: str


class LoginPayload(BaseModel):
    email: str
    password: str


def send_admin_notification(name: str, email: str, company: str, plan: str = "1 Month ($49)") -> tuple[bool, str]:
    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    notify_to = os.environ.get("ADMIN_NOTIFY_EMAIL", os.environ.get("SMTP_USER", "")).strip()

    subject = f"[CloakPulse] New Client Signup ({plan}): {name}"
    body = (
        f"A new client registered on CloakPulse and is waiting for your activation:\n\n"
        f"Name: {name}\n"
        f"Email: {email}\n"
        f"Company: {company or 'N/A'}\n"
        f"Selected Plan: {plan}\n"
        f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        f"Sign in as Admin on your dashboard and open 'Client Approvals' to Activate or Reject this account."
    )

    if resend_key and notify_to:
        try:
            req = urllib.request.Request(
                "https://api.resend.com/emails",
                data=json.dumps({
                    "from": os.environ.get("RESEND_FROM", "CloakPulse <onboarding@resend.dev>"),
                    "to": [notify_to],
                    "subject": subject,
                    "text": body,
                }).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {resend_key}",
                    "Content-Type": "application/json",
                    "User-Agent": "CloakPulse/1.0",
                },
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10).read()
            return True, "Sent via Resend"
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            return False, f"Resend HTTP {exc.code}: {err_body}"
        except Exception as exc:
            return False, f"Resend error: {exc}"

    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASSWORD", "").strip()
    if not (smtp_host and smtp_user and smtp_pass and notify_to):
        return False, "Missing SMTP_HOST / SMTP_USER / SMTP_PASSWORD / ADMIN_NOTIFY_EMAIL"
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = smtp_user
        msg["To"] = notify_to
        msg.set_content(body)
        if smtp_port == 465:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        return True, "Sent via SMTP"
    except Exception as exc:
        return False, f"SMTP error: {exc}"


@app.post("/api/signup")
def signup(payload: SignUpPayload):
    name = payload.name.strip()
    email = payload.email.strip().lower()
    company = payload.company.strip()
    password = payload.password

    if not name or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(status_code=400, detail="Valid name and email are required")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")

    conn = get_conn()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=409, detail="An account with this email already exists")

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur = conn.execute(
        "INSERT INTO users (name, email, company, plan, password_hash, role, status, created_at) VALUES (?, ?, ?, ?, ?, 'client', 'pending', ?)",
        (name, email, company, payload.plan, hash_password(password), now_str),
    )
    user_id = cur.lastrowid
    conn.commit()
    conn.close()

    # Initialize clean tenant workspace
    get_tenant_dir(user_id, seed_if_admin=False)
    save_rules(user_id, default_rules())

    notified, notify_detail = send_admin_notification(name, email, company, payload.plan)
    return {
        "pending": True,
        "notified": notified,
        "message": "Account created! Your request has been sent to the admin for activation before you can access the dashboard.",
    }


@app.post("/api/login")
def login(payload: LoginPayload):
    email = payload.email.strip().lower()
    conn = get_conn()
    row = conn.execute(
        "SELECT id, name, email, company, plan, password_hash, role, status, expires_at, allowed_countries FROM users WHERE email = ?",
        (email,),
    ).fetchone()

    if not row or not verify_password(payload.password, row["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if row["status"] == "pending":
        conn.close()
        raise HTTPException(status_code=403, detail="Your account is pending admin activation. Please wait for approval.")
    if row["status"] == "rejected":
        conn.close()
        raise HTTPException(status_code=403, detail="Your account request was declined by the admin.")

    today_str = datetime.now().strftime("%Y-%m-%d")
    if row["role"] != "admin" and row["expires_at"] and row["expires_at"] < today_str:
        conn.close()
        raise HTTPException(status_code=403, detail=f"Your subscription expired on {row['expires_at']}. Please contact admin to renew.")

    now_str = now_ist_str()
    conn.execute("UPDATE users SET last_login_at = ?, is_online = 1 WHERE id = ?", (now_str, row["id"]))
    conn.commit()
    conn.close()

    get_tenant_dir(row["id"], seed_if_admin=(row["role"] == "admin"))
    token = create_token(row["id"], row["email"], row["role"])
    return {
        "token": token,
        "user": {
            "id": row["id"],
            "name": row["name"],
            "email": row["email"],
            "company": row["company"],
            "role": row["role"],
        },
    }


@app.post("/api/logout")
def logout_endpoint(user: dict = Depends(get_current_user)):
    conn = get_conn()
    conn.execute("UPDATE users SET last_logout_at = ?, is_online = 0 WHERE id = ?", (now_ist_str(), user["id"]))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.get("/api/me")
def me(user: dict = Depends(get_current_user)):
    conn = get_conn()
    row = conn.execute("SELECT id, name, email, company, role FROM users WHERE id = ?", (user["id"],)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")
    return dict(row)


@app.get("/api/public/stats")
def public_stats():
    conn = get_conn()
    users_count = conn.execute("SELECT COUNT(*) FROM users WHERE status = 'active'").fetchone()[0]
    conn.close()
    subnets_count = 0
    isps_count = 0
    if SEED_RULES_FILE.exists():
        try:
            r = json.loads(SEED_RULES_FILE.read_text(encoding="utf-8", errors="replace"))
            subnets_count = len(r.get("blocked_subnets", []))
            isps_count = len(r.get("blocked_isps", []))
        except Exception:
            pass
    return {
        "active_users": users_count,
        "blocked_subnets": subnets_count,
        "blocked_isps": isps_count,
    }


# ---------- Admin Client Activation & Controls ----------
class UserStatusPayload(BaseModel):
    status: str  # "active" | "rejected" | "pending"


class UserCountriesPayload(BaseModel):
    allowed_countries: str = ""


def _plan_days(plan: str) -> int:
    p = (plan or "").lower()
    if "6 month" in p:
        return 180
    if "3 month" in p:
        return 90
    return 30


@app.get("/api/admin/users")
def list_users(user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    conn = get_conn()
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, name, email, company, plan, role, status, expires_at, allowed_countries, last_login_at, last_logout_at, is_online, created_at FROM users WHERE role != 'admin' ORDER BY id DESC"
        ).fetchall()
    ]
    conn.close()

    for r in rows:
        logs = read_log_rows(r["id"])
        total = len(logs)
        humans = sum(1 for x in logs if x["decision"] == "HUMAN")
        rules = load_rules(r["id"])
        r["total_hits"] = total
        r["human_hits"] = humans
        r["pass_rate"] = round((humans / total) * 100, 1) if total else 0.0
        r["master_mode"] = rules.get("master_mode", "normal")
        r["target_country"] = rules.get("target_country", "")
    return rows


@app.delete("/api/admin/users/{user_id}")
def delete_user(user_id: int, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    conn = get_conn()
    conn.execute("DELETE FROM users WHERE id = ? AND role != 'admin'", (user_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/status")
def set_user_status(user_id: int, payload: UserStatusPayload, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    new_status = payload.status.strip().lower()
    if new_status not in {"active", "rejected", "pending"}:
        raise HTTPException(status_code=400, detail="Invalid status")
    conn = get_conn()
    row = conn.execute("SELECT plan, expires_at FROM users WHERE id = ? AND role != 'admin'", (user_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Client not found")

    expires_at = row["expires_at"] or ""
    if new_status == "active" and not expires_at:
        expires_at = (datetime.now() + timedelta(days=_plan_days(row["plan"]))).strftime("%Y-%m-%d")

    conn.execute("UPDATE users SET status = ?, expires_at = ? WHERE id = ? AND role != 'admin'", (new_status, expires_at, user_id))
    conn.commit()
    conn.close()
    return {"ok": True, "user_id": user_id, "status": new_status, "expires_at": expires_at}


@app.post("/api/admin/users/{user_id}/renew")
def renew_user(user_id: int, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    conn = get_conn()
    row = conn.execute("SELECT expires_at FROM users WHERE id = ? AND role != 'admin'", (user_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Client not found")
    base = datetime.now()
    if row["expires_at"]:
        try:
            parsed = datetime.strptime(row["expires_at"], "%Y-%m-%d")
            if parsed > base:
                base = parsed
        except ValueError:
            pass
    new_exp = (base + timedelta(days=30)).strftime("%Y-%m-%d")
    conn.execute("UPDATE users SET expires_at = ?, status = 'active' WHERE id = ?", (new_exp, user_id))
    conn.commit()
    conn.close()
    return {"ok": True, "expires_at": new_exp}


@app.post("/api/admin/users/{user_id}/countries")
def set_user_countries(user_id: int, payload: UserCountriesPayload, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    raw = payload.allowed_countries.strip().upper()
    if raw == "NONE":
        clean = "NONE"
    else:
        codes = [c.strip().upper() for c in raw.split(",") if c.strip() and c.strip().upper() != "NONE"]
        clean = ",".join(dict.fromkeys(codes))
    conn = get_conn()
    conn.execute("UPDATE users SET allowed_countries = ? WHERE id = ? AND role != 'admin'", (clean, user_id))
    conn.commit()
    conn.close()
    rules = load_rules(user_id)
    rules["target_country"] = "" if clean == "NONE" else clean
    save_rules(user_id, rules)
    return {"ok": True, "allowed_countries": clean}


@app.post("/api/admin/users/{user_id}/impersonate")
def impersonate_user(user_id: int, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    conn = get_conn()
    row = conn.execute("SELECT id, name, email, company, role FROM users WHERE id = ? AND role != 'admin'", (user_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Client not found")
    get_tenant_dir(row["id"], seed_if_admin=False)
    token = create_token(row["id"], row["email"], "client")
    return {"token": token, "user": dict(row)}


@app.post("/api/admin/test-email")
def admin_test_email(user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    ok, detail = send_admin_notification("Test Client", "test@example.com", "CloakPulse Test")
    return {"ok": ok, "detail": detail}


# ---------- Tenant Workspace Helpers ----------
def default_rules() -> dict:
    return {
        "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "master_mode": "normal",
        "target_country": "DE,US,AT",
        "delivery_mode": "redirect",
        "safe_page": "index.html",
        "jitter_enabled": False,
        "jitter_safe_ratio_pct": 30,
        "money_pages": [],
        "blocked_subnets": [],
        "blocked_isps": [],
        "blocked_referrers": [],
        "blocked_user_agents": [],
        "whitelist_ips": [],
    }


def get_tenant_dir(user_id: int, seed_if_admin: bool = False) -> Path:
    t_dir = TENANTS_DIR / str(user_id)
    t_dir.mkdir(parents=True, exist_ok=True)
    rules_f = t_dir / "blocked_rules.json"
    log_f = t_dir / "traffic_log.csv"
    if seed_if_admin:
        if not rules_f.exists() and SEED_RULES_FILE.exists():
            shutil.copy2(SEED_RULES_FILE, rules_f)
        if not log_f.exists() and SEED_LOG_FILE.exists():
            shutil.copy2(SEED_LOG_FILE, log_f)
    return t_dir


def load_rules(user_id: int) -> dict:
    t_dir = get_tenant_dir(user_id)
    rules_f = t_dir / "blocked_rules.json"
    if not rules_f.exists():
        return default_rules()
    return json.loads(rules_f.read_text(encoding="utf-8", errors="replace"))


def save_rules(user_id: int, rules: dict) -> None:
    t_dir = get_tenant_dir(user_id)
    rules["last_updated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    (t_dir / "blocked_rules.json").write_text(json.dumps(rules, indent=4), encoding="utf-8")


def parse_site_spot(row: dict) -> tuple[str, str]:
    site = (row.get("Site") or "").strip()
    spot = (row.get("Spot_ID") or "").strip()
    uri = (row.get("Request_URI") or "").strip()
    if (not site or site == "N/A") and "?" in uri:
        qs = parse_qs(urlparse(uri).query)
        site = (qs.get("Site") or qs.get("site") or ["N/A"])[0]
        spot = (qs.get("Spot_ID") or qs.get("spot") or ["N/A"])[0]
    return site or "N/A", spot or "N/A"


def read_log_rows(user_id: int) -> list[dict]:
    log_f = get_tenant_dir(user_id) / "traffic_log.csv"
    if not log_f.exists():
        return []
    rows = []
    with log_f.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            if not r.get("Timestamp") and not r.get("IP"):
                continue
            site, spot = parse_site_spot(r)
            rows.append({
                "timestamp": (r.get("Timestamp") or "").strip(),
                "decision": (r.get("Decision") or "BOT").strip().upper(),
                "ip": (r.get("IP") or "").strip(),
                "country": (r.get("Country") or "XX").strip().upper(),
                "isp": (r.get("ISP") or "Unknown").strip(),
                "reason": (r.get("Reason") or "").strip(),
                "referer": (r.get("Referer") or "(Direct)").strip(),
                "request_uri": (r.get("Request_URI") or "/").strip(),
                "user_agent": (r.get("User_Agent") or "").strip(),
                "site": site,
                "spot_id": spot,
                "device_os": (r.get("Device_OS") or "Unknown").strip(),
            })
    return rows


# ---------- Analytics & Live Stream ----------
@app.get("/api/summary")
def get_summary(
    decision: str = Query("ALL"),
    country: str = Query("ALL"),
    search: str = Query(""),
    limit: int = Query(100, ge=10, le=500),
    user: dict = Depends(get_current_user),
):
    all_rows = read_log_rows(user["id"])
    total = len(all_rows)
    humans = sum(1 for r in all_rows if r["decision"] == "HUMAN")
    bots = total - humans
    pass_rate = round((humans / total) * 100, 1) if total else 0.0

    country_counts = Counter(r["country"] for r in all_rows)
    human_countries = Counter(r["country"] for r in all_rows if r["decision"] == "HUMAN")
    bot_reasons = Counter(r["reason"].split("(")[0].strip() for r in all_rows if r["decision"] != "HUMAN" and r["reason"])
    site_stats = defaultdict(lambda: {"human": 0, "bot": 0})
    timeline = defaultdict(lambda: {"human": 0, "bot": 0})

    for r in all_rows:
        bucket = r["timestamp"][11:13] + ":00" if len(r["timestamp"]) >= 13 else "00:00"
        key = "human" if r["decision"] == "HUMAN" else "bot"
        timeline[bucket][key] += 1
        if r["site"] != "N/A":
            site_stats[r["site"]][key] += 1

    q = search.strip().lower()
    filtered = []
    for r in reversed(all_rows):
        if decision != "ALL" and r["decision"] != decision:
            continue
        if country != "ALL" and r["country"] != country:
            continue
        if q:
            hay = f"{r['ip']} {r['country']} {r['isp']} {r['reason']} {r['site']} {r['referer']}".lower()
            if q not in hay:
                continue
        filtered.append(r)
        if len(filtered) >= limit:
            break

    return {
        "kpis": {
            "total": total,
            "humans": humans,
            "bots": bots,
            "pass_rate": pass_rate,
            "unique_ips": len({r["ip"] for r in all_rows}),
        },
        "timeline": [{"hour": h, **timeline[h]} for h in sorted(timeline.keys())],
        "top_countries": [{"country": c, "total": n, "human": human_countries[c]} for c, n in country_counts.most_common(8)],
        "top_reasons": [{"reason": k, "count": v} for k, v in bot_reasons.most_common(7)],
        "top_sites": [
            {"site": s, "human": d["human"], "bot": d["bot"], "total": d["human"] + d["bot"]}
            for s, d in sorted(site_stats.items(), key=lambda x: x[1]["human"] + x[1]["bot"], reverse=True)[:8]
        ],
        "countries_list": sorted(country_counts.keys()),
        "rows": filtered,
    }


@app.post("/api/load-demo")
def load_demo(user: dict = Depends(get_current_user)):
    t_dir = get_tenant_dir(user["id"], seed_if_admin=False)
    if SEED_RULES_FILE.exists():
        shutil.copy2(SEED_RULES_FILE, t_dir / "blocked_rules.json")
    if SEED_LOG_FILE.exists():
        shutil.copy2(SEED_LOG_FILE, t_dir / "traffic_log.csv")
    return {"ok": True}


# ---------- Rules & Controls ----------
@app.get("/api/rules")
def get_rules(user: dict = Depends(get_current_user)):
    rules = load_rules(user["id"])
    conn = get_conn()
    u_row = conn.execute("SELECT allowed_countries FROM users WHERE id = ?", (user["id"],)).fetchone()
    conn.close()
    allowed = (u_row["allowed_countries"] if u_row else "") or ""
    return {
        "master_mode": rules.get("master_mode", "normal"),
        "target_country": rules.get("target_country", "DE,US,AT"),
        "allowed_countries": allowed,
        "delivery_mode": rules.get("delivery_mode", "redirect"),
        "safe_page": rules.get("safe_page", "index.html"),
        "jitter_enabled": bool(rules.get("jitter_enabled", False)),
        "jitter_min_seconds": int(rules.get("jitter_min_seconds", 72)),
        "jitter_max_seconds": int(rules.get("jitter_max_seconds", 132)),
        "jitter_safe_ratio_pct": int(rules.get("jitter_safe_ratio_pct", 30)),
        "money_pages": rules.get("money_pages", []),
        "whitelist_ips": rules.get("whitelist_ips", []),
        "counts": {
            "subnets": len(rules.get("blocked_subnets", [])),
            "isps": len(rules.get("blocked_isps", [])),
            "referrers": len(rules.get("blocked_referrers", [])),
            "user_agents": len(rules.get("blocked_user_agents", [])),
        },
        "last_updated": rules.get("last_updated", ""),
    }


class RulesUpdatePayload(BaseModel):
    master_mode: Optional[str] = None
    target_country: Optional[str] = None
    delivery_mode: Optional[str] = None
    safe_page: Optional[str] = None
    jitter_enabled: Optional[bool] = None
    jitter_min_seconds: Optional[int] = None
    jitter_max_seconds: Optional[int] = None
    jitter_safe_ratio_pct: Optional[int] = None
    money_pages: Optional[list[str]] = None
    whitelist_ips: Optional[list[str]] = None


@app.post("/api/rules")
def update_rules(payload: RulesUpdatePayload, user: dict = Depends(get_current_user)):
    rules = load_rules(user["id"])
    if payload.master_mode is not None:
        rules["master_mode"] = payload.master_mode
    if payload.target_country is not None:
        requested = [c.strip().upper() for c in payload.target_country.split(",") if c.strip()]
        conn = get_conn()
        u_row = conn.execute("SELECT allowed_countries FROM users WHERE id = ?", (user["id"],)).fetchone()
        conn.close()
        allowed_str = (u_row["allowed_countries"] if u_row else "") or ""
        if allowed_str == "NONE":
            raise HTTPException(status_code=403, detail="All countries are currently rejected by Admin")
        if allowed_str:
            allowed_set = {c.strip().upper() for c in allowed_str.split(",") if c.strip()}
            requested = [c for c in requested if c in allowed_set]
            if not requested:
                raise HTTPException(status_code=403, detail=f"Your plan only allows: {allowed_str}")
        rules["target_country"] = ",".join(requested)
    if payload.delivery_mode is not None:
        rules["delivery_mode"] = payload.delivery_mode
    if payload.safe_page is not None:
        rules["safe_page"] = payload.safe_page.strip() or "index.html"
    if payload.jitter_enabled is not None:
        rules["jitter_enabled"] = payload.jitter_enabled
    if payload.jitter_min_seconds is not None:
        rules["jitter_min_seconds"] = max(10, min(600, int(payload.jitter_min_seconds)))
    if payload.jitter_max_seconds is not None:
        rules["jitter_max_seconds"] = max(int(rules.get("jitter_min_seconds", 72)), min(900, int(payload.jitter_max_seconds)))
    if payload.jitter_safe_ratio_pct is not None:
        rules["jitter_safe_ratio_pct"] = max(0, min(100, int(payload.jitter_safe_ratio_pct)))
    if payload.money_pages is not None:
        rules["money_pages"] = [u.strip() for u in payload.money_pages if u.strip()]
    if payload.whitelist_ips is not None:
        rules["whitelist_ips"] = [ip.strip() for ip in payload.whitelist_ips if ip.strip()]
    save_rules(user["id"], rules)
    return {"ok": True, "last_updated": rules["last_updated"]}


class QuickBlockPayload(BaseModel):
    kind: str
    value: str


@app.post("/api/rules/quick-action")
def quick_rule_action(payload: QuickBlockPayload, user: dict = Depends(get_current_user)):
    rules = load_rules(user["id"])
    val = payload.value.strip()
    if not val:
        raise HTTPException(status_code=400, detail="Value is required")

    if payload.kind == "subnet":
        parts = val.split(".")
        prefix = f"{parts[0]}.{parts[1]}.{parts[2]}." if len(parts) >= 3 else val
        lst = rules.setdefault("blocked_subnets", [])
        if prefix not in lst:
            lst.append(prefix)
    elif payload.kind == "isp":
        lst = rules.setdefault("blocked_isps", [])
        if val.lower() not in [x.lower() for x in lst]:
            lst.append(val.lower())
    elif payload.kind == "referrer":
        lst = rules.setdefault("blocked_referrers", [])
        if val.lower() not in [x.lower() for x in lst]:
            lst.append(val.lower())
    elif payload.kind == "whitelist":
        lst = rules.setdefault("whitelist_ips", [])
        if val not in lst:
            lst.append(val)
    else:
        raise HTTPException(status_code=400, detail="Unknown action kind")

    save_rules(user["id"], rules)
    return {"ok": True}


# ---------- Log Upload & Remote Sync ----------
@app.post("/api/logs/upload")
async def upload_log_csv(file: UploadFile = File(...), user: dict = Depends(get_current_user)):
    content = (await file.read()).decode("utf-8", errors="replace").lstrip("\ufeff")
    if "Timestamp" not in content or "Decision" not in content:
        raise HTTPException(status_code=400, detail="Invalid traffic log CSV format")
    t_dir = get_tenant_dir(user["id"])
    (t_dir / "traffic_log.csv").write_text(content, encoding="utf-8")
    return {"ok": True}


class RemoteSyncPayload(BaseModel):
    log_url: str


@app.get("/api/remote/config")
def get_remote_config(user: dict = Depends(get_current_user)):
    cfg_f = get_tenant_dir(user["id"]) / "remote_config.json"
    if cfg_f.exists():
        return json.loads(cfg_f.read_text(encoding="utf-8"))
    return {"log_url": "", "last_sync": ""}


@app.post("/api/remote/sync")
def sync_remote_log(payload: RemoteSyncPayload, user: dict = Depends(get_current_user)):
    url = payload.log_url.strip()
    if not url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Enter a valid http(s) URL to traffic_log.csv")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "CloakPulse-Sync/1.0"})
        text = urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="replace")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to fetch remote log: {exc}")

    if "Timestamp" not in text or "Decision" not in text:
        raise HTTPException(status_code=400, detail="Remote URL did not return a valid traffic_log.csv")

    lines = text.splitlines(keepends=True)
    if len(lines) > 5001:
        lines = [lines[0]] + lines[-5000:]
    t_dir = get_tenant_dir(user["id"])
    (t_dir / "traffic_log.csv").write_text("".join(lines), encoding="utf-8")

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    (t_dir / "remote_config.json").write_text(json.dumps({"log_url": url, "last_sync": now_str}), encoding="utf-8")
    return {"ok": True, "rows": len(lines) - 1, "last_sync": now_str}


# ---------- Live Cloaker Campaign Endpoint (/c/{client_id}) ----------
_MASTER_DEFENSE_CACHE: dict | None = None
_JITTER_STATE: dict[int, dict] = {}


def _get_master_defense() -> dict:
    global _MASTER_DEFENSE_CACHE
    if _MASTER_DEFENSE_CACHE is None:
        if SEED_RULES_FILE.exists():
            _MASTER_DEFENSE_CACHE = json.loads(SEED_RULES_FILE.read_text(encoding="utf-8", errors="replace"))
        else:
            _MASTER_DEFENSE_CACHE = {}
    return _MASTER_DEFENSE_CACHE


def _append_tenant_log(user_id: int, row: list[str]) -> None:
    log_f = get_tenant_dir(user_id) / "traffic_log.csv"
    write_header = not log_f.exists() or log_f.stat().st_size == 0
    with log_f.open("a", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow([
                "Timestamp", "Decision", "IP", "Country", "ISP", "Reason",
                "Referer", "Request_URI", "Sec_Fetch_Site", "X_Requested_With",
                "User_Agent", "Site", "Spot_ID", "Device_OS",
            ])
        writer.writerow(row)


def _serve_safe_or_redirect(target: str) -> RedirectResponse | HTMLResponse:
    t = (target or "index.html").strip()
    if t.startswith(("http://", "https://")):
        return RedirectResponse(url=t, status_code=302)
    return HTMLResponse(
        content="<!DOCTYPE html><html><head><meta charset='utf-8'><title>Welcome</title></head>"
                "<body style='font-family:sans-serif;max-width:720px;margin:40px auto;padding:20px;'>"
                "<h1>Welcome</h1><p>Thank you for visiting our page.</p></body></html>",
        status_code=200,
    )


def _detect_os(ua: str) -> str:
    u = ua.lower()
    if "windows" in u:
        return "Windows"
    if "android" in u:
        return "Android"
    if "iphone" in u or "ipad" in u or "ios" in u:
        return "iOS"
    if "mac os" in u or "macintosh" in u:
        return "macOS"
    if "linux" in u:
        return "Linux"
    return "Unknown"


@app.get("/c/{client_id}")
def cloak_campaign_hit(client_id: int, request: Request):
    conn = get_conn()
    u = conn.execute("SELECT id, status, allowed_countries, expires_at FROM users WHERE id = ? AND role != 'admin'", (client_id,)).fetchone()
    conn.close()
    if not u or u["status"] != "active":
        return _serve_safe_or_redirect("index.html")

    rules = load_rules(client_id)
    master = _get_master_defense()

    safe_page = rules.get("safe_page") or "index.html"
    money_pages = rules.get("money_pages") or []
    whitelist = set(rules.get("whitelist_ips") or [])

    forwarded = request.headers.get("x-forwarded-for", "")
    visitor_ip = (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-real-ip")
        or (forwarded.split(",")[0].strip() if forwarded else "")
        or (request.client.host if request.client else "127.0.0.1")
    )
    ua = request.headers.get("user-agent", "")
    ua_low = ua.lower()
    referer = request.headers.get("referer", "(Direct)")
    sec_fetch = request.headers.get("sec-fetch-site", "N/A")
    x_req = request.headers.get("x-requested-with", "N/A")
    req_uri = str(request.url.path) + (f"?{request.url.query}" if request.url.query else "")
    qs = request.query_params
    site = qs.get("Site") or qs.get("site") or "N/A"
    spot_id = qs.get("Spot_ID") or qs.get("spot") or "N/A"
    device_os = _detect_os(ua)
    ts = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")

    country = (request.headers.get("cf-ipcountry") or request.headers.get("x-country-code") or "XX").strip().upper()
    isp_name = "Unknown"

    def log_and_route(decision: str, reason: str, target_url: str):
        _append_tenant_log(client_id, [
            ts, decision, visitor_ip, country, isp_name, reason,
            referer, req_uri, sec_fetch, x_req, ua, site, spot_id, device_os,
        ])
        return _serve_safe_or_redirect(target_url)

    # 1. Whitelist bypass
    if visitor_ip in whitelist and money_pages:
        return log_and_route("HUMAN", "Whitelisted IP", random.choice(money_pages))

    # 2. Master Shield mode
    if rules.get("master_mode") == "shield":
        return log_and_route("BOT", "Master Shield Mode", safe_page)

    # 3. User-Agent & Headless checks
    if len(ua) < 15:
        return log_and_route("BOT", "Invalid User-Agent", safe_page)
    for b_ua in set((rules.get("blocked_user_agents") or []) + (master.get("blocked_user_agents") or [])):
        if b_ua and b_ua.lower() in ua_low:
            return log_and_route("BOT", f"Known Scraper ({b_ua})", safe_page)

    # 4. Datacenter subnet checks
    for subnet in set((rules.get("blocked_subnets") or []) + (master.get("blocked_subnets") or [])):
        if subnet and visitor_ip.startswith(subnet):
            return log_and_route("BOT", f"Datacenter Subnet ({subnet}*)", safe_page)

    # 5. Referrer checks
    ref_low = referer.lower()
    for b_ref in set((rules.get("blocked_referrers") or []) + (master.get("blocked_referrers") or [])):
        if b_ref and b_ref.lower() in ref_low:
            return log_and_route("BOT", f"Blocked Referrer ({b_ref})", safe_page)

    # 6. Geo & ISP lookup (if country header missing)
    if country in {"", "XX"} and visitor_ip not in {"127.0.0.1", "::1"}:
        try:
            res = urllib.request.urlopen(
                f"http://ip-api.com/json/{visitor_ip}?fields=status,countryCode,isp,org,hosting,proxy",
                timeout=1,
            ).read().decode("utf-8", errors="replace")
            ip_info = json.loads(res)
            if ip_info.get("status") == "success":
                country = (ip_info.get("countryCode") or "XX").upper()
                isp_name = f"{ip_info.get('isp', '')} {ip_info.get('org', '')}".strip() or "Unknown"
                if ip_info.get("hosting") or ip_info.get("proxy"):
                    return log_and_route("BOT", "Hosting/Proxy Flag", safe_page)
        except Exception:
            pass

    isp_low = isp_name.lower()
    for kw in set((rules.get("blocked_isps") or []) + (master.get("blocked_isps") or [])):
        if kw and kw.lower() in isp_low:
            return log_and_route("BOT", f"Blocked ISP ({kw})", safe_page)

    # 7. Target Country enforcement
    allowed_raw = (u["allowed_countries"] or "").strip().upper()
    if allowed_raw == "NONE":
        return log_and_route("BOT", "All Countries Rejected by Admin", safe_page)
    target_str = rules.get("target_country") or ""
    allowed_targets = [c.strip().upper() for c in target_str.split(",") if c.strip()]
    if allowed_raw:
        plan_set = {c.strip().upper() for c in allowed_raw.split(",") if c.strip()}
        allowed_targets = [c for c in allowed_targets if c in plan_set] or list(plan_set)
    if allowed_targets and country not in {"", "XX"} and country not in allowed_targets:
        return log_and_route("BOT", f"Foreign Geo Block ({country})", safe_page)

    # 8. Jitter Mode
    if rules.get("jitter_enabled"):
        now_t = time.time()
        st = _JITTER_STATE.get(client_id)
        if not st or now_t >= st["until"]:
            min_s = int(rules.get("jitter_min_seconds", 72))
            max_s = max(min_s, int(rules.get("jitter_max_seconds", 132)))
            ratio = int(rules.get("jitter_safe_ratio_pct", 30))
            is_safe = random.randint(1, 100) <= ratio
            st = {"safe": is_safe, "until": now_t + random.randint(min_s, max_s)}
            _JITTER_STATE[client_id] = st
        if st["safe"]:
            return log_and_route("BOT", "Jitter Safe Cycle", safe_page)

    # 9. Human verified -> Money Page
    if not money_pages:
        return log_and_route("BOT", "No Money Page Configured", safe_page)
    chosen = random.choice(money_pages)
    return log_and_route("HUMAN", f"Delivered -> {chosen}", chosen)


# ---------- Static UI ----------
@app.get("/")
def serve_index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/styles.css")
def serve_css():
    return FileResponse(STATIC_DIR / "styles.css")


@app.get("/dashboard.js")
def serve_js():
    return FileResponse(STATIC_DIR / "dashboard.js")


@app.get("/favicon.svg")
@app.get("/favicon.ico")
def serve_favicon():
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")
