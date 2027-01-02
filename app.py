import csv
import hashlib
import hmac
import json
import math
import os
import random
import re
import shutil
import smtplib
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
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


class ChangePasswordPayload(BaseModel):
    current_password: str
    new_password: str


@app.post("/api/admin/change-password")
def admin_change_password(payload: ChangePasswordPayload, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    if len(payload.new_password) < 6:
        raise HTTPException(status_code=400, detail="New password must be at least 6 characters")
    conn = get_conn()
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
    if not row or not verify_password(payload.current_password, row["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(payload.new_password), user["id"]))
    conn.commit()
    conn.close()
    return {"ok": True, "message": "Admin password updated successfully"}


class AdGenPayload(BaseModel):
    platform: str = "telegram_whatsapp"
    goal: str = "bot_defense"
    tone: str = "direct"
    brand_url: str = "https://cloak-dashboard-production.up.railway.app/"
    custom_note: str = ""


@app.post("/api/admin/generate-ad")
def admin_generate_ad(payload: AdGenPayload, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    url = (payload.brand_url or "https://cloak-dashboard-production.up.railway.app/").strip()
    note = payload.custom_note.strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()

    if openai_key:
        try:
            prompt = (
                f"Write high-converting marketing copy for CloakPulse ({url}), a real-time (<1ms) traffic filtering, "
                f"bot defense, geo/device targeting, and live analytics SaaS for media buyers.\n"
                f"Plans: 1 Month $49, 3 Months $129, 6 Months $229. Support: garry.fleetops@gmail.com.\n"
                f"Platform: {payload.platform}. Goal: {payload.goal}. Tone: {payload.tone}. Extra note: {note or 'None'}.\n"
                f"If platform is google_meta_ads, avoid the word 'cloaker' and focus on 'bot protection & ad-fraud filtering'.\n"
                f"Return JSON with keys: headline, post_copy, dm_script, targeting_tips."
            )
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=json.dumps({
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": prompt}],
                    "response_format": {"type": "json_object"},
                }).encode("utf-8"),
                headers={"Authorization": f"Bearer {openai_key}", "Content-Type": "application/json"},
                method="POST",
            )
            raw = json.loads(urllib.request.urlopen(req, timeout=15).read().decode("utf-8"))
            parsed = json.loads(raw["choices"][0]["message"]["content"])
            return {"mode": "openai", **parsed}
        except Exception:
            pass

    extra_line = f"\n{note}" if note else ""
    if payload.platform == "google_meta_ads":
        headline = "Stop Paying for Bot & Scraper Clicks — Filter Traffic in <1ms"
        post_copy = (
            f"Protect your ad budget from datacenter bots, scrapers, and non-target traffic.\n\n"
            f"CloakPulse inspects every click before your page loads:\n"
            f"- 2,400+ datacenter subnets & 130+ hosting/VPN ASNs blocked\n"
            f"- Country (DE, AT, CH, US, AU) & Device (Desktop/Mobile) filtering\n"
            f"- Live Human vs. Bot analytics + 1-click index.php connector\n\n"
            f"Plans start at $49/mo ($129 for 3 mo, $229 for 6 mo).{extra_line}\n"
            f"Request access: {url}"
        )
        targeting_tips = "Target interests: Media Buying, Performance Marketing, Affiliate Marketing, Google Ads, Ad Fraud Prevention. Avoid restricted terms in ad headlines."
    elif payload.platform == "linkedin":
        headline = "How Media Buyers Cut Wasted Ad Spend with Sub-1ms Bot Defense"
        post_copy = (
            f"Most performance campaigns lose 15-35% of clicks to datacenter bots, scrapers, and unwanted geos.\n\n"
            f"We built CloakPulse to give media buyers and agencies full control:\n"
            f"1. Pure-RAM Filtering (<1ms) blocking 2,400+ subnets & 130+ hosting/VPN ASNs\n"
            f"2. Multi-Campaign, Geo & Device (Desktop/Mobile) targeting\n"
            f"3. Live Traffic Stream with Site/Spot ID telemetry\n"
            f"4. Custom Domain support via 1-click index.php connector\n\n"
            f"Plans: $49 (1 mo) | $129 (3 mo) | $229 (6 mo).{extra_line}\n"
            f"Request activation: {url}\n"
            f"Contact: garry.fleetops@gmail.com\n\n"
            f"#PerformanceMarketing #MediaBuying #AdTech #BotProtection #AffiliateMarketing"
        )
        targeting_tips = "Post Tuesday-Thursday mornings, attach a screenshot of the live CloakPulse dashboard, and reply to comments with the signup link."
    elif payload.platform == "forums":
        headline = "[CloakPulse] Sub-1ms Traffic Cloaker & Bot Defense | Multi-Campaign | From $49/mo"
        post_copy = (
            f"CloakPulse — Real-Time Traffic Filtering & Bot Defense for Media Buyers\n\n"
            f"Key Features:\n"
            f"- Sub-1ms Pure-RAM filtering (2,400+ datacenter subnets, 130+ VPN/hosting ASNs)\n"
            f"- Multiple campaigns per account + Desktop/Mobile device targeting\n"
            f"- Geo targeting (DE, AT, CH, US, AU & custom) + Jitter Stealth Mode\n"
            f"- Live Human vs. Bot stream + TrafficJunky Site/Spot ID tracking\n"
            f"- Hosted campaign link OR 1-click index.php for your own domain\n\n"
            f"Pricing: $49 (1 Month) | $129 (3 Months) | $229 (6 Months){extra_line}\n"
            f"Sign up for activation: {url} | Support: garry.fleetops@gmail.com"
        )
        targeting_tips = "Post in Marketplace / Traffic & Cloaking threads on BlackHatWorld, AffiliateFix, and STM Forum."
    elif payload.platform == "ad_networks":
        headline = "Stop Losing TrafficJunky & Pop Spend to Bots — Filter in <1ms"
        post_copy = (
            f"Running TrafficJunky, ExoClick, or Pop traffic?\n\n"
            f"CloakPulse filters datacenter bots, spy tools, and wrong-country clicks in <1ms:\n"
            f"- Track clean vs. bot-heavy Site & Spot IDs live\n"
            f"- Desktop / Mobile device filter + Jitter Mode\n"
            f"- Use our link or your own domain (1-click index.php)\n\n"
            f"From $49/mo.{extra_line} Get started: {url}"
        )
        targeting_tips = "Run native/banner/pop placements targeting DE, US, AT, CH, AU desktop & mobile media-buyer traffic."
    else:
        headline = "Stop Losing Ad Spend to Bots & Scrapers — CloakPulse (<1ms)"
        post_copy = (
            f"CloakPulse filters bots, scrapers & spy tools in <1ms before your offer loads:\n"
            f"- 2,400+ datacenter subnets & 130+ hosting/VPN ASNs blocked\n"
            f"- Multi-campaign, Geo (DE/AT/CH/US/AU), Device & Jitter Mode\n"
            f"- Live Human vs. Bot stream + Site/Spot ID analytics\n"
            f"- Hosted link OR 1-click index.php on your own domain\n\n"
            f"Plans: $49 (1 mo) | $129 (3 mo) | $229 (6 mo).{extra_line}\n"
            f"Sign up: {url}"
        )
        targeting_tips = "Share in Telegram & WhatsApp media-buying groups, pinned messages, and direct DMs to active ad buyers."

    dm_script = (
        f"Hi! Saw you run paid traffic campaigns. We built CloakPulse ({url}) — a <1ms bot-defense & "
        f"traffic-filtering dashboard (blocks 2,400+ datacenter subnets, supports DE/AT/CH/US/AU, Desktop/Mobile, "
        f"and 1-click index.php on your own domain). Plans start at $49/mo. Happy to activate a workspace if you'd like to check it out!"
    )

    return {
        "mode": "template",
        "headline": headline,
        "post_copy": post_copy,
        "dm_script": dm_script,
        "targeting_tips": targeting_tips,
    }


# ---------- Admin AI Lead Finder Agent ----------
class LeadSearchPayload(BaseModel):
    niche: str = "media_buyers"
    country: str = "us"
    custom_query: str = ""
    limit: int = 12


class LeadStatusPayload(BaseModel):
    status: str  # "new" | "contacted" | "replied"


_JUNK_DOMAINS = (
    "wikipedia.org", "wiktionary.org", "cambridge.org", "merriam-webster.com",
    "thesaurus.com", "thefreedictionary.com", "linguee.", "encyclo.nl",
    "betekenis-definitie.nl", "dictionary.com", "urbandictionary.com",
)


def _extract_contact(text: str, url: str) -> str:
    raw_emails = re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text or "")
    emails = [
        e for e in raw_emails
        if not any(bad in e.lower() for bad in ("example.com", "sentry.io", "wixpress", ".png", ".jpg", ".svg", ".webp", "yourdomain"))
    ]
    tg = re.findall(r"t\.me/([a-zA-Z0-9_]{5,})", text or "")
    parts = []
    if emails:
        parts.append(emails[0])
    if tg:
        parts.append(f"t.me/{tg[0]}")
    return " | ".join(parts) if parts else url


def _fetch_page_contacts(url: str) -> str:
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        )
        html = urllib.request.urlopen(req, timeout=3).read(120_000).decode("utf-8", errors="replace")
        return _extract_contact(html, url)
    except Exception:
        return url


def _search_serper_google(query: str, max_items: int = 10, gl: str = "us") -> tuple[list[dict], str]:
    serper_key = os.environ.get("SERPER_API_KEY", "").strip()
    if not serper_key:
        return [], "No SERPER_API_KEY"
    results = []
    try:
        body_payload = {"q": query, "num": max_items}
        if gl and gl != "global":
            body_payload["gl"] = gl
        req = urllib.request.Request(
            "https://google.serper.dev/search",
            data=json.dumps(body_payload).encode("utf-8"),
            headers={
                "X-API-KEY": serper_key,
                "Content-Type": "application/json",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            },
            method="POST",
        )
        data = json.loads(urllib.request.urlopen(req, timeout=10).read().decode("utf-8"))
        for item in data.get("organic", [])[:max_items]:
            title = (item.get("title") or "").strip()
            link = (item.get("link") or "").strip()
            snippet = (item.get("snippet") or "").strip()
            if title and link and not any(j in link.lower() for j in _JUNK_DOMAINS):
                results.append({"title": title, "url": link, "snippet": snippet})
        return results, ""
    except urllib.error.HTTPError as exc:
        return [], f"Serper HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')[:120]}"
    except Exception as exc:
        return [], f"Serper error: {exc}"


def _search_hn_algolia(query: str, max_items: int = 10) -> list[dict]:
    results = []
    try:
        url = f"https://hn.algolia.com/api/v1/search?query={urllib.parse.quote_plus(query)}&tags=story&hitsPerPage={max_items}"
        data = json.loads(urllib.request.urlopen(url, timeout=10).read().decode("utf-8"))
        for h in data.get("hits", []):
            title = (h.get("title") or "").strip()
            author = (h.get("author") or "").strip()
            oid = h.get("objectID", "")
            link = f"https://news.ycombinator.com/item?id={oid}" if oid else (h.get("url") or "")
            if title and link:
                results.append({
                    "title": f"{title} (by {author})" if author else title,
                    "url": link,
                    "snippet": f"HN Author: https://news.ycombinator.com/user?id={author}" if author else "",
                })
    except Exception:
        pass
    return results


@app.get("/api/admin/leads")
def admin_list_leads(user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    conn = get_conn()
    # Remove any old dictionary/junk false-positives
    for junk in list(_JUNK_DOMAINS) + ["reverso.net", "support.microsoft.com", "shabdkosh.com", "techbaked.com", "vishwabharathihighschool.com"]:
        conn.execute("DELETE FROM leads WHERE source_url LIKE ?", (f"%{junk}%",))
    conn.commit()
    rows = [dict(r) for r in conn.execute("SELECT * FROM leads ORDER BY id DESC LIMIT 100").fetchall()]
    conn.close()
    return rows


@app.post("/api/admin/find-leads")
def admin_find_leads(payload: LeadSearchPayload, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    niche_queries = {
        "adult_pop_buyers": "trafficjunky exoclick trafficstars media buyer telegram contact",
        "cloaker_seekers": "ad cloaker safe page money page affiliate marketing",
        "high_risk_verticals": "nutra dating sweeps casino media buyer paid traffic telegram",
        "push_pop_buyers": "popads propellerads richads media buyer affiliate contact",
        "affiliate_forums": "blackhatworld affiliatefix cloaker media buyer",
    }
    query = payload.custom_query.strip() or niche_queries.get(payload.niche, niche_queries["adult_pop_buyers"])

    has_serper = bool(os.environ.get("SERPER_API_KEY", "").strip())
    err_msg = ""
    if has_serper:
        found, err_msg = _search_serper_google(query, max_items=min(15, max(5, payload.limit)), gl=payload.country.strip().lower())
    else:
        found = _search_hn_algolia("ad fraud bot traffic", max_items=10)

    conn = get_conn()
    for junk in list(_JUNK_DOMAINS) + ["reverso.net", "support.microsoft.com", "shabdkosh.com", "techbaked.com", "vishwabharathihighschool.com"]:
        conn.execute("DELETE FROM leads WHERE source_url LIKE ?", (f"%{junk}%",))

    added = 0
    now_str = now_ist_str()
    for item in found:
        contact = _extract_contact(f"{item['title']} {item['snippet']}", item["url"])
        if has_serper and contact == item["url"]:
            contact = _fetch_page_contacts(item["url"])
        cur = conn.execute(
            """INSERT OR IGNORE INTO leads (name, channel, contact, source_url, snippet, status, created_at)
               VALUES (?, ?, ?, ?, ?, 'new', ?)""",
            (item["title"][:120], payload.niche, contact[:160], item["url"], item["snippet"][:300], now_str),
        )
        if cur.rowcount > 0:
            added += 1

    conn.commit()
    rows = [dict(r) for r in conn.execute("SELECT * FROM leads ORDER BY id DESC LIMIT 100").fetchall()]
    conn.close()
    return {
        "found": len(found),
        "added": added,
        "source": "serper_google" if has_serper else "hn_stories_only",
        "error": err_msg,
        "query": query,
        "leads": rows,
    }


@app.post("/api/admin/leads/{lead_id}/status")
def admin_update_lead_status(lead_id: int, payload: LeadStatusPayload, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    st = payload.status.strip().lower()
    if st not in {"new", "contacted", "replied"}:
        raise HTTPException(status_code=400, detail="Invalid lead status")
    conn = get_conn()
    conn.execute("UPDATE leads SET status = ? WHERE id = ?", (st, lead_id))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.delete("/api/admin/leads/{lead_id}")
def admin_delete_lead(lead_id: int, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    conn = get_conn()
    conn.execute("DELETE FROM leads WHERE id = ?", (lead_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


# ---------- Tenant Workspace Helpers ----------
def default_rules() -> dict:
    return {
        "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "master_mode": "normal",
        "target_country": "DE,US,AT",
        "device_filter": "ALL",
        "delivery_mode": "redirect",
        "safe_page": "index.html",
        "live_batch_size": 1,
        "jitter_enabled": False,
        "jitter_min_seconds": 72,
        "jitter_max_seconds": 132,
        "jitter_safe_ratio_pct": 30,
        "jitter_auto_start_minutes": 0,
        "jitter_auto_start_at": 0.0,
        "jitter_repeat_count": 0,
        "jitter_runs_done": 0,
        "js_gate_enabled": False,
        "require_site_macros": False,
        "money_pages": [],
        "money_page_rules": [],
        "blocked_subnets": [],
        "blocked_isps": [],
        "blocked_referrers": [],
        "blocked_user_agents": [],
        "whitelist_ips": [],
    }


def _campaigns_file(user_id: int) -> Path:
    return get_tenant_dir(user_id) / "campaigns.json"


def list_campaigns(user_id: int) -> list[dict]:
    cf = _campaigns_file(user_id)
    if cf.exists():
        data = json.loads(cf.read_text(encoding="utf-8", errors="replace"))
        if data:
            return data
    # Initialize default campaign from blocked_rules.json
    base = load_rules(user_id)
    default_camp = {
        "id": "default",
        "name": "Main Campaign",
        "rules": base,
    }
    cf.write_text(json.dumps([default_camp], indent=4), encoding="utf-8")
    return [default_camp]


def save_campaigns(user_id: int, camps: list[dict]) -> None:
    _campaigns_file(user_id).write_text(json.dumps(camps, indent=4), encoding="utf-8")


def get_campaign_rules(user_id: int, camp_id: str = "default") -> dict:
    camps = list_campaigns(user_id)
    for c in camps:
        if c["id"] == camp_id:
            return c["rules"]
    return camps[0]["rules"]


def save_campaign_rules(user_id: int, camp_id: str, rules: dict) -> None:
    rules["last_updated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    camps = list_campaigns(user_id)
    updated = False
    for c in camps:
        if c["id"] == camp_id:
            c["rules"] = rules
            updated = True
            break
    if not updated:
        camps.append({"id": camp_id, "name": camp_id, "rules": rules})
    save_campaigns(user_id, camps)
    if camp_id == "default":
        save_rules(user_id, rules)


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


LOG_COLUMNS = [
    "Timestamp", "Decision", "IP", "Country", "ISP", "Reason",
    "Referer", "Request_URI", "Sec_Fetch_Site", "X_Requested_With",
    "User_Agent", "Site", "Spot_ID", "Device_OS", "Campaign",
]


def get_campaign_log_file(user_id: int, camp_id: str = "default") -> Path:
    return get_tenant_dir(user_id) / "traffic_log.csv"


def read_log_rows(user_id: int, camp_id: str = "default") -> list[dict]:
    log_f = get_tenant_dir(user_id) / "traffic_log.csv"
    if not log_f.exists():
        return []
    rows = []
    target_camp = (camp_id or "default").strip()
    with log_f.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            if not r.get("Timestamp") and not r.get("IP"):
                continue
            row_camp = (r.get("Campaign") or "default").strip() or "default"
            if target_camp != "ALL" and row_camp != target_camp:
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
                "campaign": row_camp,
            })
    return rows


# ---------- Analytics & Live Stream ----------
@app.get("/api/summary")
def get_summary(
    camp_id: str = Query("default"),
    decision: str = Query("ALL"),
    country: str = Query("ALL"),
    search: str = Query(""),
    limit: int = Query(100, ge=10, le=500),
    user: dict = Depends(get_current_user),
):
    all_rows = read_log_rows(user["id"], camp_id)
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
class CampaignCreatePayload(BaseModel):
    name: str


@app.get("/api/campaigns")
def api_list_campaigns(user: dict = Depends(get_current_user)):
    camps = list_campaigns(user["id"])
    return [{"id": c["id"], "name": c["name"]} for c in camps]


@app.post("/api/campaigns")
def api_create_campaign(payload: CampaignCreatePayload, user: dict = Depends(get_current_user)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Campaign name is required")
    camps = list_campaigns(user["id"])
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "camp"
    camp_id = f"{slug}-{len(camps) + 1}"
    camps.append({"id": camp_id, "name": name, "rules": default_rules()})
    save_campaigns(user["id"], camps)
    return {"id": camp_id, "name": name}


@app.delete("/api/campaigns/{camp_id}")
def api_delete_campaign(camp_id: str, user: dict = Depends(get_current_user)):
    camps = list_campaigns(user["id"])
    if len(camps) <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last remaining campaign")
    remaining = [c for c in camps if c["id"] != camp_id]
    if len(remaining) == len(camps):
        raise HTTPException(status_code=404, detail="Campaign not found")
    save_campaigns(user["id"], remaining)
    state_key = f"{user['id']}:{camp_id}"
    _JITTER_STATE.pop(state_key, None)
    _MONEY_ROTATION_STATE.pop(state_key, None)
    return {"ok": True, "next_id": remaining[0]["id"]}


@app.get("/api/rules")
def get_rules(camp_id: str = Query("default"), user: dict = Depends(get_current_user)):
    rules = get_campaign_rules(user["id"], camp_id)
    conn = get_conn()
    u_row = conn.execute("SELECT allowed_countries FROM users WHERE id = ?", (user["id"],)).fetchone()
    conn.close()
    allowed = (u_row["allowed_countries"] if u_row else "") or ""
    rot_status = _get_rotation_status(user["id"], camp_id, rules)
    jitter_status = _get_jitter_status(user["id"], camp_id, rules)
    return {
        "camp_id": camp_id,
        "master_mode": rules.get("master_mode", "normal"),
        "target_country": rules.get("target_country", "DE,US,AT"),
        "device_filter": rules.get("device_filter", "ALL"),
        "allowed_countries": allowed,
        "delivery_mode": rules.get("delivery_mode", "redirect"),
        "safe_page": rules.get("safe_page", "index.html"),
        "live_batch_size": int(rules.get("live_batch_size", 1)),
        "jitter_enabled": bool(rules.get("jitter_enabled", False)),
        "jitter_min_seconds": int(rules.get("jitter_min_seconds", 72)),
        "jitter_max_seconds": int(rules.get("jitter_max_seconds", 132)),
        "jitter_safe_ratio_pct": int(rules.get("jitter_safe_ratio_pct", 30)),
        "jitter_auto_start_minutes": int(rules.get("jitter_auto_start_minutes", 0)),
        "jitter_repeat_count": int(rules.get("jitter_repeat_count", 0)),
        "js_gate_enabled": bool(rules.get("js_gate_enabled", False)),
        "require_site_macros": bool(rules.get("require_site_macros", False)),
        "jitter_status": jitter_status,
        "money_pages": rules.get("money_pages", []),
        "money_page_rules": rules.get("money_page_rules") or [
            {"url": u, "enabled": True, "duration_minutes": 0}
            for u in (rules.get("money_pages") or [])
        ],
        "rotation_status": rot_status,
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
    camp_id: str = "default"
    master_mode: Optional[str] = None
    target_country: Optional[str] = None
    device_filter: Optional[str] = None
    delivery_mode: Optional[str] = None
    safe_page: Optional[str] = None
    live_batch_size: Optional[int] = None
    jitter_enabled: Optional[bool] = None
    jitter_min_seconds: Optional[int] = None
    jitter_max_seconds: Optional[int] = None
    jitter_safe_ratio_pct: Optional[int] = None
    jitter_auto_start_minutes: Optional[int] = None
    jitter_repeat_count: Optional[int] = None
    js_gate_enabled: Optional[bool] = None
    require_site_macros: Optional[bool] = None
    money_pages: Optional[list[str]] = None
    money_page_rules: Optional[list[dict]] = None
    whitelist_ips: Optional[list[str]] = None


@app.post("/api/rules")
def update_rules(payload: RulesUpdatePayload, user: dict = Depends(get_current_user)):
    rules = get_campaign_rules(user["id"], payload.camp_id)
    if payload.master_mode is not None:
        rules["master_mode"] = payload.master_mode
    if payload.device_filter is not None:
        df = payload.device_filter.strip().upper()
        if df in {"ALL", "DESKTOP", "MOBILE"}:
            rules["device_filter"] = df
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
    if payload.live_batch_size is not None:
        rules["live_batch_size"] = max(1, min(100, int(payload.live_batch_size)))
    if payload.jitter_enabled is not None:
        was_enabled = bool(rules.get("jitter_enabled", False))
        rules["jitter_enabled"] = payload.jitter_enabled
        rules["jitter_auto_start_at"] = 0.0
        if not payload.jitter_enabled:
            rules["jitter_runs_done"] = 0
        j_key = f"{user['id']}:{payload.camp_id}"
        if not payload.jitter_enabled:
            _JITTER_STATE.pop(j_key, None)
        elif not was_enabled and int(rules.get("jitter_safe_ratio_pct", 30)) > 0:
            min_s = int(rules.get("jitter_min_seconds", 72))
            max_s = max(min_s, int(rules.get("jitter_max_seconds", 132)))
            _JITTER_STATE[j_key] = {"safe": True, "until": time.time() + random.randint(min_s, max_s), "cycles_done": 1}
    if payload.jitter_min_seconds is not None:
        rules["jitter_min_seconds"] = max(10, min(600, int(payload.jitter_min_seconds)))
    if payload.jitter_max_seconds is not None:
        rules["jitter_max_seconds"] = max(int(rules.get("jitter_min_seconds", 72)), min(900, int(payload.jitter_max_seconds)))
    if payload.jitter_safe_ratio_pct is not None:
        rules["jitter_safe_ratio_pct"] = max(0, min(100, int(payload.jitter_safe_ratio_pct)))
    if payload.jitter_auto_start_minutes is not None:
        mins = max(0, min(1440, int(payload.jitter_auto_start_minutes)))
        rules["jitter_auto_start_minutes"] = mins
        rules["jitter_runs_done"] = 0
        if mins > 0 and not rules.get("jitter_enabled"):
            rules["jitter_auto_start_at"] = time.time() + mins * 60
        else:
            rules["jitter_auto_start_at"] = 0.0
    if payload.jitter_repeat_count is not None:
        rules["jitter_repeat_count"] = max(0, min(100, int(payload.jitter_repeat_count)))
    if payload.js_gate_enabled is not None:
        rules["js_gate_enabled"] = bool(payload.js_gate_enabled)
    if payload.require_site_macros is not None:
        rules["require_site_macros"] = bool(payload.require_site_macros)
    if payload.money_page_rules is not None:
        cleaned_rules = []
        for item in payload.money_page_rules:
            url = str(item.get("url") or "").strip()
            if not url:
                continue
            cleaned_rules.append({
                "url": url,
                "enabled": bool(item.get("enabled", True)),
                "duration_minutes": max(0, int(item.get("duration_minutes") or 0)),
            })
        rules["money_page_rules"] = cleaned_rules
        rules["money_pages"] = [r["url"] for r in cleaned_rules if r["enabled"]]
        _sync_rotation_after_edit(user["id"], payload.camp_id, rules)
    elif payload.money_pages is not None:
        urls = [u.strip() for u in payload.money_pages if u.strip()]
        rules["money_pages"] = urls
        rules["money_page_rules"] = [{"url": u, "enabled": True, "duration_minutes": 0} for u in urls]
        _sync_rotation_after_edit(user["id"], payload.camp_id, rules)
    if payload.whitelist_ips is not None:
        rules["whitelist_ips"] = [ip.strip() for ip in payload.whitelist_ips if ip.strip()]
    save_campaign_rules(user["id"], payload.camp_id, rules)
    return {"ok": True, "last_updated": rules["last_updated"]}


class ActivateMoneyPagePayload(BaseModel):
    camp_id: str = "default"
    url: str


@app.post("/api/rules/activate-money-page")
def activate_money_page_now(payload: ActivateMoneyPagePayload, user: dict = Depends(get_current_user)):
    rules = get_campaign_rules(user["id"], payload.camp_id)
    active = _get_active_money_items(rules)
    target_url = payload.url.strip()
    active_urls = [item["url"] for item in active]
    if target_url not in active_urls:
        raise HTTPException(status_code=400, detail="Save Rules first or ensure this URL is Active")
    key = f"{user['id']}:{payload.camp_id}"
    batch_size = max(1, min(len(active), int(rules.get("live_batch_size", 1))))
    st = _MONEY_ROTATION_STATE.get(key) or {"live": {}, "next_idx": 0}
    live = st.get("live", {})
    now_t = time.time()
    if target_url not in live:
        if len(live) >= batch_size and live:
            oldest_url = min(live, key=lambda u: live[u])
            live.pop(oldest_url, None)
        live[target_url] = now_t
    else:
        live[target_url] = now_t
    st["live"] = live
    _MONEY_ROTATION_STATE[key] = st
    return {"ok": True, "active_url": target_url}


class QuickBlockPayload(BaseModel):
    camp_id: str = "default"
    kind: str
    value: str


@app.post("/api/rules/quick-action")
def quick_rule_action(payload: QuickBlockPayload, user: dict = Depends(get_current_user)):
    rules = get_campaign_rules(user["id"], payload.camp_id)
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

    save_campaign_rules(user["id"], payload.camp_id, rules)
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


@app.get("/api/logs/download")
def download_log_csv(camp_id: str = Query("default"), user: dict = Depends(get_current_user)):
    log_f = get_tenant_dir(user["id"]) / "traffic_log.csv"
    if not log_f.exists():
        content = ",".join(LOG_COLUMNS) + "\n"
    else:
        content = log_f.read_text(encoding="utf-8", errors="replace")
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="traffic_log.csv"'},
    )


@app.delete("/api/logs")
def clear_campaign_logs(camp_id: str = Query("default"), user: dict = Depends(get_current_user)):
    log_f = get_tenant_dir(user["id"]) / "traffic_log.csv"
    target_camp = (camp_id or "default").strip()
    kept_rows = []
    if log_f.exists():
        with log_f.open("r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for r in reader:
                row_camp = (r.get("Campaign") or "default").strip() or "default"
                if row_camp != target_camp:
                    kept_rows.append([r.get(col, "") if col != "Campaign" else row_camp for col in LOG_COLUMNS])
    with log_f.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(LOG_COLUMNS)
        writer.writerows(kept_rows)
    return {"ok": True, "camp_id": target_camp}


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
_JITTER_STATE: dict[str, dict] = {}
_MONEY_ROTATION_STATE: dict[str, dict] = {}


def _get_jitter_status(client_id: int, camp_id: str, rules: dict) -> dict:
    key = f"{client_id}:{camp_id}"
    now_t = time.time()
    auto_mins = int(rules.get("jitter_auto_start_minutes", 0))
    repeat_count = int(rules.get("jitter_repeat_count", 0))
    runs_done = int(rules.get("jitter_runs_done", 0))
    ratio = int(rules.get("jitter_safe_ratio_pct", 30))

    if not rules.get("jitter_enabled"):
        auto_at = float(rules.get("jitter_auto_start_at") or 0.0)
        if auto_at > 0:
            if now_t < auto_at:
                _JITTER_STATE.pop(key, None)
                return {
                    "enabled": False,
                    "safe": False,
                    "remaining_seconds": 0,
                    "scheduled": True,
                    "auto_start_remaining": max(1, int(auto_at - now_t)),
                    "cycles_done": runs_done + 1 if repeat_count > 0 else 0,
                    "repeat_count": repeat_count,
                }
            # Scheduled delay elapsed: auto-start Jitter now
            runs_done += 1
            rules["jitter_enabled"] = True
            rules["jitter_auto_start_at"] = 0.0
            rules["jitter_runs_done"] = runs_done
            save_campaign_rules(client_id, camp_id, rules)
            min_s = int(rules.get("jitter_min_seconds", 72))
            max_s = max(min_s, int(rules.get("jitter_max_seconds", 132)))
            _JITTER_STATE[key] = {
                "safe": ratio > 0,
                "until": now_t + random.randint(min_s, max_s),
                "cycles_done": 1,
            }
        else:
            _JITTER_STATE.pop(key, None)
            return {
                "enabled": False,
                "safe": False,
                "remaining_seconds": 0,
                "scheduled": False,
                "auto_start_remaining": 0,
                "cycles_done": 0,
                "repeat_count": repeat_count,
            }

    st = _JITTER_STATE.get(key)
    if not st or now_t >= st["until"]:
        prev_cycles = int(st.get("cycles_done", 1)) if st else 0
        if auto_mins > 0 and repeat_count > 0:
            run_cycles = 2 if (0 < ratio < 100) else 1
            if st and prev_cycles >= run_cycles:
                _JITTER_STATE.pop(key, None)
                rules["jitter_enabled"] = False
                if runs_done < repeat_count:
                    rules["jitter_auto_start_at"] = now_t + auto_mins * 60
                    save_campaign_rules(client_id, camp_id, rules)
                    return {
                        "enabled": False,
                        "safe": False,
                        "remaining_seconds": 0,
                        "scheduled": True,
                        "auto_start_remaining": auto_mins * 60,
                        "cycles_done": runs_done + 1,
                        "repeat_count": repeat_count,
                    }
                rules["jitter_auto_start_at"] = 0.0
                rules["jitter_runs_done"] = 0
                save_campaign_rules(client_id, camp_id, rules)
                return {
                    "enabled": False,
                    "safe": False,
                    "remaining_seconds": 0,
                    "scheduled": False,
                    "auto_start_remaining": 0,
                    "cycles_done": runs_done,
                    "repeat_count": repeat_count,
                }
        elif st and repeat_count > 0 and prev_cycles >= repeat_count:
            rules["jitter_enabled"] = False
            rules["jitter_auto_start_at"] = 0.0
            rules["jitter_runs_done"] = 0
            _JITTER_STATE.pop(key, None)
            save_campaign_rules(client_id, camp_id, rules)
            return {
                "enabled": False,
                "safe": False,
                "remaining_seconds": 0,
                "scheduled": False,
                "auto_start_remaining": 0,
                "cycles_done": prev_cycles,
                "repeat_count": repeat_count,
            }

        min_s = int(rules.get("jitter_min_seconds", 72))
        max_s = max(min_s, int(rules.get("jitter_max_seconds", 132)))
        if auto_mins > 0 and repeat_count > 0 and prev_cycles == 1 and 0 < ratio < 100:
            is_safe = False
        else:
            is_safe = random.randint(1, 100) <= ratio
        st = {"safe": is_safe, "until": now_t + random.randint(min_s, max_s), "cycles_done": prev_cycles + 1}
        _JITTER_STATE[key] = st

    display_cycle = runs_done if (auto_mins > 0 and repeat_count > 0 and runs_done > 0) else int(st.get("cycles_done", 1))
    return {
        "enabled": True,
        "safe": bool(st["safe"]),
        "remaining_seconds": max(0, int(st["until"] - now_t)),
        "scheduled": False,
        "auto_start_remaining": 0,
        "cycles_done": display_cycle,
        "repeat_count": repeat_count,
    }


def _get_active_money_items(rules: dict) -> list[dict]:
    page_rules = rules.get("money_page_rules")
    if page_rules is not None:
        return [r for r in page_rules if r.get("enabled", True) and str(r.get("url", "")).strip()]
    return [{"url": u, "enabled": True, "duration_minutes": 0} for u in (rules.get("money_pages") or []) if str(u).strip()]


def _sync_rotation_after_edit(client_id: int, camp_id: str, rules: dict) -> None:
    key = f"{client_id}:{camp_id}"
    st = _MONEY_ROTATION_STATE.get(key)
    active = _get_active_money_items(rules)
    if not active or not any(int(r.get("duration_minutes") or 0) > 0 for r in active):
        _MONEY_ROTATION_STATE.pop(key, None)
        return
    if not st or "live" not in st:
        return
    active_set = {r["url"] for r in active}
    batch_size = max(1, min(len(active), int(rules.get("live_batch_size", 1))))
    live = {u: ts for u, ts in st["live"].items() if u in active_set}
    while len(live) > batch_size:
        oldest = min(live, key=lambda u: live[u])
        live.pop(oldest, None)
    st["live"] = live
    _MONEY_ROTATION_STATE[key] = st


def _get_rotation_status(client_id: int, camp_id: str, rules: dict) -> dict:
    all_configured = [r for r in (rules.get("money_page_rules") or []) if str(r.get("url", "")).strip()]
    active = _get_active_money_items(rules)
    if not active:
        return {
            "has_timers": False,
            "exhausted": len(all_configured) > 0,
            "active_url": "",
            "active_urls": [],
            "per_url_remaining": {},
            "remaining_seconds": 0,
        }
    has_timers = any(int(r.get("duration_minutes") or 0) > 0 for r in active)
    if not has_timers:
        return {
            "has_timers": False,
            "exhausted": False,
            "active_url": "",
            "active_urls": [r["url"] for r in active],
            "per_url_remaining": {},
            "remaining_seconds": 0,
        }

    batch_size = max(1, min(len(active), int(rules.get("live_batch_size", 1))))
    key = f"{client_id}:{camp_id}"
    now_t = time.time()
    dur_map = {r["url"]: int(r.get("duration_minutes") or 0) for r in active}

    st = _MONEY_ROTATION_STATE.get(key)
    if not st or "live" not in st:
        st = {"live": {}}
        _MONEY_ROTATION_STATE[key] = st

    live: dict[str, float] = {u: ts for u, ts in st["live"].items() if u in dur_map}

    # Check if Jitter Mode is currently in a Safe Cycle (pauses Money Page timers)
    j_st = _get_jitter_status(client_id, camp_id, rules) if rules.get("jitter_enabled") else {"safe": False}
    is_jitter_paused = bool(j_st.get("safe"))

    if is_jitter_paused:
        if "paused_at" not in st:
            st["paused_at"] = now_t
        effective_now = st["paused_at"]
    else:
        if "paused_at" in st:
            paused_delta = max(0.0, now_t - st.pop("paused_at"))
            live = {u: ts + paused_delta for u, ts in live.items()}
        effective_now = now_t

    # Auto-pause & disable any live URL whose timer has completed (skipped while Jitter Safe Cycle is active)
    expired_urls = set()
    if not is_jitter_paused:
        for u, started_at in list(live.items()):
            d_min = dur_map.get(u, 0)
            if d_min > 0 and (effective_now - started_at) >= (d_min * 60):
                expired_urls.add(u)
                live.pop(u, None)

    if expired_urls:
        page_rules = rules.get("money_page_rules") or []
        for item in page_rules:
            if item.get("url") in expired_urls:
                item["enabled"] = False
        rules["money_page_rules"] = page_rules
        rules["money_pages"] = [r["url"] for r in page_rules if r.get("enabled", True)]
        save_campaign_rules(client_id, camp_id, rules)
        active = _get_active_money_items(rules)
        dur_map = {r["url"]: int(r.get("duration_minutes") or 0) for r in active}

    # Fill empty slots strictly in sequential order from remaining enabled URLs
    if active:
        batch_size = max(1, min(len(active), int(rules.get("live_batch_size", 1))))
        for item in active:
            if len(live) >= batch_size:
                break
            u = item["url"]
            if u not in live:
                live[u] = effective_now

    st["live"] = live

    per_url_remaining = {}
    for u, started_at in live.items():
        d_min = dur_map.get(u, 0)
        if d_min > 0:
            secs_left = (d_min * 60) - (effective_now - started_at)
            per_url_remaining[u] = max(1, math.ceil(secs_left))
        else:
            per_url_remaining[u] = 0

    live_list = list(live.keys())
    return {
        "has_timers": len(active) > 0,
        "exhausted": len(active) == 0 and len(all_configured) > 0,
        "active_url": live_list[0] if live_list else "",
        "active_urls": live_list,
        "per_url_remaining": per_url_remaining,
        "remaining_seconds": per_url_remaining.get(live_list[0], 0) if live_list else 0,
    }


def _pick_money_page(client_id: int, camp_id: str, rules: dict) -> str | None:
    active = _get_active_money_items(rules)
    if not active:
        return None
    has_timers = any(int(r.get("duration_minutes") or 0) > 0 for r in active)
    if not has_timers:
        return random.choice(active)["url"]
    status = _get_rotation_status(client_id, camp_id, rules)
    live_urls = status.get("active_urls") or []
    return random.choice(live_urls) if live_urls else active[0]["url"]


def _get_master_defense() -> dict:
    global _MASTER_DEFENSE_CACHE
    if _MASTER_DEFENSE_CACHE is None:
        if SEED_RULES_FILE.exists():
            _MASTER_DEFENSE_CACHE = json.loads(SEED_RULES_FILE.read_text(encoding="utf-8", errors="replace"))
        else:
            _MASTER_DEFENSE_CACHE = {}
    return _MASTER_DEFENSE_CACHE


def _append_tenant_log(user_id: int, row: list[str], camp_id: str = "default") -> None:
    log_f = get_tenant_dir(user_id) / "traffic_log.csv"
    write_header = not log_f.exists() or log_f.stat().st_size == 0
    if not write_header:
        with log_f.open("r", encoding="utf-8", errors="replace", newline="") as f:
            first_line = f.readline().strip()
        if "Campaign" not in first_line:
            existing_rows = list(csv.reader(log_f.open("r", encoding="utf-8", errors="replace", newline="")))
            with log_f.open("w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(LOG_COLUMNS)
                for old_r in existing_rows[1:]:
                    if old_r:
                        w.writerow((old_r + [""] * 14)[:14] + ["default"])
    with log_f.open("a", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(LOG_COLUMNS)
        writer.writerow((list(row) + [""] * 14)[:14] + [camp_id or "default"])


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


_IP_INFO_CACHE: dict[str, tuple[float, dict]] = {}
_JS_GATE_SECRET = os.environ.get("CLOAK_SECRET", "cloakpulse-js-gate-2026")


def _make_js_gate_token(visitor_ip: str) -> str:
    ts = str(int(time.time()))
    sig = hashlib.sha256(f"{_JS_GATE_SECRET}:{visitor_ip}:{ts}".encode("utf-8")).hexdigest()[:16]
    return f"{ts}.{sig}"


def _verify_js_gate_token(token: str, visitor_ip: str) -> bool:
    if not token or "." not in token:
        return False
    ts_str, sig = token.split(".", 1)
    if not ts_str.isdigit() or abs(int(time.time()) - int(ts_str)) > 120:
        return False
    expected = hashlib.sha256(f"{_JS_GATE_SECRET}:{visitor_ip}:{ts_str}".encode("utf-8")).hexdigest()[:16]
    return hmac.compare_digest(sig, expected)


def _serve_js_gate_page(request: Request, visitor_ip: str, safe_page: str) -> HTMLResponse:
    token = _make_js_gate_token(visitor_ip)
    sep = "&" if request.url.query else "?"
    next_url = str(request.url) + f"{sep}jv={urllib.parse.quote(token)}"
    safe_target = safe_page if safe_page.startswith(("http://", "https://")) else "/"
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Redirecting...</title>
<style>body{{margin:0;background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;}}</style>
</head><body><div>Verifying browser...</div>
<script>
(function(){{
  var isBot = Boolean(navigator.webdriver || window.outerWidth === 0 || window.outerHeight === 0 || !navigator.languages || navigator.languages.length === 0);
  if (isBot) {{ window.location.replace({json.dumps(safe_target)}); return; }}
  var done = false;
  function go(){{ if (done) return; done = true; window.location.replace({json.dumps(next_url)}); }}
  window.addEventListener("mousemove", go, {{once:true,passive:true}});
  window.addEventListener("touchstart", go, {{once:true,passive:true}});
  window.addEventListener("scroll", go, {{once:true,passive:true}});
  setTimeout(go, 650);
}})();
</script></body></html>"""
    return HTMLResponse(content=html, status_code=200)


def _lookup_ip_info(visitor_ip: str) -> dict:
    now_t = time.time()
    cached = _IP_INFO_CACHE.get(visitor_ip)
    if cached and (now_t - cached[0]) < 3600:
        return cached[1]
    try:
        res = urllib.request.urlopen(
            f"http://ip-api.com/json/{visitor_ip}?fields=status,countryCode,isp,org,hosting,proxy",
            timeout=1,
        ).read().decode("utf-8", errors="replace")
        info = json.loads(res)
        if info.get("status") == "success":
            _IP_INFO_CACHE[visitor_ip] = (now_t, info)
            return info
    except Exception:
        pass
    return {}


def _evaluate_cloak(
    client_id: int,
    camp_id: str,
    visitor_ip: str,
    ua: str,
    referer: str,
    sec_fetch: str,
    x_req: str,
    req_uri: str,
    site: str,
    spot_id: str,
    header_country: str = "XX",
) -> tuple[str, str, str]:
    conn = get_conn()
    u = conn.execute("SELECT id, status, allowed_countries, expires_at FROM users WHERE id = ? AND role != 'admin'", (client_id,)).fetchone()
    conn.close()
    if not u or u["status"] != "active":
        return "BOT", "Inactive Account", "index.html"

    rules = get_campaign_rules(client_id, camp_id)
    master = _get_master_defense()

    safe_page = rules.get("safe_page") or "index.html"
    money_pages = rules.get("money_pages") or []
    whitelist = set(rules.get("whitelist_ips") or [])
    ua_low = ua.lower()
    device_os = _detect_os(ua)
    is_mobile = device_os in {"Android", "iOS"}
    ts = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
    country = (header_country or "XX").strip().upper()
    isp_name = "Unknown"

    def log_res(decision: str, reason: str, target_url: str) -> tuple[str, str, str]:
        _append_tenant_log(client_id, [
            ts, decision, visitor_ip, country, isp_name, reason,
            referer, req_uri, sec_fetch, x_req, ua, site, spot_id, device_os,
        ], camp_id=camp_id)
        return decision, reason, target_url

    if visitor_ip in whitelist:
        wl_target = _pick_money_page(client_id, camp_id, rules)
        if wl_target:
            return log_res("HUMAN", "Whitelisted IP", wl_target)

    if rules.get("master_mode") == "shield":
        return log_res("BOT", "Master Shield Mode", safe_page)

    if len(ua) < 15:
        return log_res("BOT", "Invalid User-Agent", safe_page)
    for b_ua in set((rules.get("blocked_user_agents") or []) + (master.get("blocked_user_agents") or [])):
        if b_ua and b_ua.lower() in ua_low:
            return log_res("BOT", f"Known Scraper ({b_ua})", safe_page)

    device_filter = (rules.get("device_filter") or "ALL").upper()
    if device_filter == "DESKTOP" and is_mobile:
        return log_res("BOT", f"Device Filter (Mobile blocked, {device_os})", safe_page)
    if device_filter == "MOBILE" and not is_mobile:
        return log_res("BOT", f"Device Filter (Desktop blocked, {device_os})", safe_page)

    for subnet in set((rules.get("blocked_subnets") or []) + (master.get("blocked_subnets") or [])):
        if subnet and visitor_ip.startswith(subnet):
            return log_res("BOT", f"Datacenter Subnet ({subnet}*)", safe_page)

    ref_low = referer.lower()
    for b_ref in set((rules.get("blocked_referrers") or []) + (master.get("blocked_referrers") or [])):
        if b_ref and b_ref.lower() in ref_low:
            return log_res("BOT", f"Blocked Referrer ({b_ref})", safe_page)

    if visitor_ip not in {"127.0.0.1", "::1", "testclient"}:
        ip_info = _lookup_ip_info(visitor_ip)
        if ip_info:
            if country in {"", "XX"}:
                country = (ip_info.get("countryCode") or "XX").upper()
            isp_name = f"{ip_info.get('isp', '')} {ip_info.get('org', '')}".strip() or "Unknown"
            if ip_info.get("hosting") or ip_info.get("proxy"):
                return log_res("BOT", "Hosting/Proxy Flag", safe_page)

    if rules.get("require_site_macros") and (site in {"", "N/A"} or spot_id in {"", "N/A"}):
        return log_res("BOT", "Missing Site/Spot_ID Macro", safe_page)

    isp_low = isp_name.lower()
    for kw in set((rules.get("blocked_isps") or []) + (master.get("blocked_isps") or [])):
        if kw and kw.lower() in isp_low:
            return log_res("BOT", f"Blocked ISP ({kw})", safe_page)

    allowed_raw = (u["allowed_countries"] or "").strip().upper()
    if allowed_raw == "NONE":
        return log_res("BOT", "All Countries Rejected by Admin", safe_page)
    target_str = rules.get("target_country") or ""
    allowed_targets = [c.strip().upper() for c in target_str.split(",") if c.strip()]
    if allowed_raw:
        plan_set = {c.strip().upper() for c in allowed_raw.split(",") if c.strip()}
        allowed_targets = [c for c in allowed_targets if c in plan_set] or list(plan_set)
    if allowed_targets and country not in {"", "XX"} and country not in allowed_targets:
        return log_res("BOT", f"Foreign Geo Block ({country})", safe_page)

    if rules.get("jitter_enabled"):
        j_st = _get_jitter_status(client_id, camp_id, rules)
        if j_st["safe"]:
            return log_res("BOT", "Jitter Safe Cycle", safe_page)

    chosen = _pick_money_page(client_id, camp_id, rules)
    if not chosen:
        return log_res("BOT", "All Money Pages Paused or Empty", safe_page)
    return log_res("HUMAN", f"Delivered [{camp_id}] -> {chosen}", chosen)


@app.get("/c/{client_id}")
@app.get("/c/{client_id}/{camp_id}")
def cloak_campaign_hit(client_id: int, request: Request, camp_id: str = "default"):
    forwarded = request.headers.get("x-forwarded-for", "")
    visitor_ip = (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-real-ip")
        or (forwarded.split(",")[0].strip() if forwarded else "")
        or (request.client.host if request.client else "127.0.0.1")
    )
    qs = request.query_params
    rules = get_campaign_rules(client_id, camp_id)
    if rules.get("js_gate_enabled") and not _verify_js_gate_token(qs.get("jv", ""), visitor_ip):
        return _serve_js_gate_page(request, visitor_ip, rules.get("safe_page") or "index.html")

    _, _, target_url = _evaluate_cloak(
        client_id=client_id,
        camp_id=camp_id,
        visitor_ip=visitor_ip,
        ua=request.headers.get("user-agent", ""),
        referer=request.headers.get("referer", "(Direct)"),
        sec_fetch=request.headers.get("sec-fetch-site", "N/A"),
        x_req=request.headers.get("x-requested-with", "N/A"),
        req_uri=str(request.url.path) + (f"?{request.url.query}" if request.url.query else ""),
        site=qs.get("Site") or qs.get("site") or "N/A",
        spot_id=qs.get("Spot_ID") or qs.get("spot") or "N/A",
        header_country=request.headers.get("cf-ipcountry") or request.headers.get("x-country-code") or "XX",
    )
    return _serve_safe_or_redirect(target_url)


@app.get("/api/cloak-check/{client_id}/{camp_id}")
def cloak_check_json(client_id: int, camp_id: str, request: Request):
    qs = request.query_params
    visitor_ip = qs.get("ip", "127.0.0.1")
    rules = get_campaign_rules(client_id, camp_id)
    if rules.get("js_gate_enabled") and not _verify_js_gate_token(qs.get("jv", ""), visitor_ip):
        return {
            "decision": "GATE",
            "reason": "JS Motion Gate",
            "target": rules.get("safe_page") or "index.html",
            "token": _make_js_gate_token(visitor_ip),
        }

    decision, reason, target_url = _evaluate_cloak(
        client_id=client_id,
        camp_id=camp_id,
        visitor_ip=visitor_ip,
        ua=qs.get("ua", ""),
        referer=qs.get("ref", "(Direct)"),
        sec_fetch="N/A",
        x_req="N/A",
        req_uri=qs.get("uri", "/"),
        site=qs.get("Site") or qs.get("site") or "N/A",
        spot_id=qs.get("Spot_ID") or qs.get("spot") or "N/A",
        header_country=qs.get("cc", "XX"),
    )
    return {"decision": decision, "reason": reason, "target": target_url}


@app.get("/api/connector-php")
def download_connector_php(request: Request, camp_id: str = Query("default"), user: dict = Depends(get_current_user)):
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    if host and not host.startswith(("localhost", "127.0.0.1")):
        proto = "https"
    origin = f"{proto}://{host}".rstrip("/")
    php_code = f"""<?php
// CloakPulse Custom Domain Connector (Campaign: {camp_id})
@error_reporting(0);
$ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? ($_SERVER['HTTP_X_REAL_IP'] ?? ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1')));
if (strpos($ip, ',') !== false) {{ $ip = trim(explode(',', $ip)[0]); }}
$cc = $_SERVER['HTTP_CF_IPCOUNTRY'] ?? ($_SERVER['HTTP_X_COUNTRY_CODE'] ?? 'XX');
$qs = http_build_query([
    'ip' => $ip,
    'cc' => $cc,
    'ua' => $_SERVER['HTTP_USER_AGENT'] ?? '',
    'ref' => $_SERVER['HTTP_REFERER'] ?? '(Direct)',
    'uri' => $_SERVER['REQUEST_URI'] ?? '/',
    'Site' => $_GET['Site'] ?? ($_GET['site'] ?? 'N/A'),
    'Spot_ID' => $_GET['Spot_ID'] ?? ($_GET['spot'] ?? 'N/A'),
    'jv' => $_GET['jv'] ?? '',
]);
$api = "{origin}/api/cloak-check/{user['id']}/{camp_id}?" . $qs;
$ch = curl_init($api);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
curl_setopt($ch, CURLOPT_TIMEOUT, 4);
$res = curl_exec($ch);
curl_close($ch);
$data = $res ? json_decode($res, true) : null;
if (($data['decision'] ?? '') === 'GATE' && !empty($data['token'])) {{
    $tok = rawurlencode($data['token']);
    $uri = $_SERVER['REQUEST_URI'] ?? '/';
    $sep = (strpos($uri, '?') !== false) ? '&' : '?';
    $next = $uri . $sep . 'jv=' . $tok;
    $safe = $data['target'] ?? 'index.html';
    echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Redirecting...</title><style>body{{margin:0;background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;}}</style></head><body><div>Verifying browser...</div><script>(function(){{var isBot=Boolean(navigator.webdriver||window.outerWidth===0||window.outerHeight===0||!navigator.languages||navigator.languages.length===0);if(isBot){{var s=' . json_encode($safe) . ';if(s.indexOf("http")===0)window.location.replace(s);else window.location.replace("/");return;}}var done=false;function go(){{if(done)return;done=true;window.location.replace(' . json_encode($next) . ');}}window.addEventListener("mousemove",go,{{once:true,passive:true}});window.addEventListener("touchstart",go,{{once:true,passive:true}});window.addEventListener("scroll",go,{{once:true,passive:true}});setTimeout(go,650);}})();</script></body></html>';
    exit;
}}
$target = $data['target'] ?? (file_exists(__DIR__ . '/safe.html') ? 'safe.html' : 'index.html');
if (strpos($target, 'http://') === 0 || strpos($target, 'https://') === 0) {{
    header('Location: ' . $target, true, 302);
    exit;
}}
if (file_exists(__DIR__ . '/' . $target)) {{
    include(__DIR__ . '/' . $target);
}} else {{
    echo '<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Welcome</h1></body></html>';
}}
"""
    return Response(
        content=php_code,
        media_type="application/x-httpd-php",
        headers={"Content-Disposition": 'attachment; filename="index.php"'},
    )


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
