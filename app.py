import csv
import hashlib
import hmac
import io
import json
import os
import re
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"
RULES_FILE = DATA_DIR / "blocked_rules.json"
LOG_FILE = DATA_DIR / "traffic_log.csv"
REMOTE_CFG_FILE = DATA_DIR / "remote_config.json"

DASHBOARD_PIN = os.environ.get("DASHBOARD_PIN", "7788")
SECRET_KEY = os.environ.get("APP_SECRET_KEY", "cloaker-live-dash-secret-2026")

app = FastAPI(title="CloakPulse Live Dashboard")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------- Auth ----------
def make_token(pin: str) -> str:
    sig = hmac.new(SECRET_KEY.encode("utf-8"), pin.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"admin:{sig}"


def verify_token(authorization: Optional[str] = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="PIN authentication required")
    token = authorization.split(" ", 1)[1].strip()
    expected = make_token(DASHBOARD_PIN)
    if not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="Invalid session")
    return "admin"


class PinPayload(BaseModel):
    pin: str


@app.post("/api/login")
def login(payload: PinPayload):
    if payload.pin.strip() != DASHBOARD_PIN:
        raise HTTPException(status_code=401, detail="Invalid PIN")
    return {"token": make_token(DASHBOARD_PIN)}


# ---------- Helpers ----------
def load_rules() -> dict:
    if not RULES_FILE.exists():
        return {
            "master_mode": "normal",
            "target_country": "DE,US,AT",
            "delivery_mode": "redirect",
            "jitter_enabled": False,
            "jitter_safe_ratio_pct": 30,
            "money_pages": [],
            "blocked_subnets": [],
            "blocked_isps": [],
            "blocked_referrers": [],
            "whitelist_ips": [],
        }
    return json.loads(RULES_FILE.read_text(encoding="utf-8", errors="replace"))


def save_rules(rules: dict) -> None:
    rules["last_updated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    RULES_FILE.write_text(json.dumps(rules, indent=4), encoding="utf-8")


def parse_site_spot(row: dict) -> tuple[str, str]:
    site = (row.get("Site") or "").strip()
    spot = (row.get("Spot_ID") or "").strip()
    uri = (row.get("Request_URI") or "").strip()
    if (not site or site == "N/A") and "?" in uri:
        qs = parse_qs(urlparse(uri).query)
        site = (qs.get("Site") or qs.get("site") or ["N/A"])[0]
        spot = (qs.get("Spot_ID") or qs.get("spot") or ["N/A"])[0]
    return site or "N/A", spot or "N/A"


def read_log_rows() -> list[dict]:
    if not LOG_FILE.exists():
        return []
    rows = []
    with LOG_FILE.open("r", encoding="utf-8", errors="replace", newline="") as f:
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
    _: str = Depends(verify_token),
):
    all_rows = read_log_rows()
    total = len(all_rows)
    humans = sum(1 for r in all_rows if r["decision"] == "HUMAN")
    bots = total - humans
    pass_rate = round((humans / total) * 100, 1) if total else 0.0

    # Breakdowns
    country_counts = Counter(r["country"] for r in all_rows)
    human_countries = Counter(r["country"] for r in all_rows if r["decision"] == "HUMAN")
    bot_reasons = Counter(r["reason"].split("(")[0].strip() for r in all_rows if r["decision"] != "HUMAN" and r["reason"])
    bot_isps = Counter(r["isp"] for r in all_rows if r["decision"] != "HUMAN" and r["isp"] != "Unknown")
    site_stats = defaultdict(lambda: {"human": 0, "bot": 0})
    timeline = defaultdict(lambda: {"human": 0, "bot": 0})

    for r in all_rows:
        bucket = r["timestamp"][11:13] + ":00" if len(r["timestamp"]) >= 13 else "00:00"
        key = "human" if r["decision"] == "HUMAN" else "bot"
        timeline[bucket][key] += 1
        if r["site"] != "N/A":
            site_stats[r["site"]][key] += 1

    # Filter rows for table (newest first)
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
        "top_isps": [{"isp": k, "count": v} for k, v in bot_isps.most_common(7)],
        "top_sites": [
            {"site": s, "human": d["human"], "bot": d["bot"], "total": d["human"] + d["bot"]}
            for s, d in sorted(site_stats.items(), key=lambda x: x[1]["human"] + x[1]["bot"], reverse=True)[:8]
        ],
        "countries_list": sorted(country_counts.keys()),
        "rows": filtered,
    }


# ---------- Rules & Controls ----------
@app.get("/api/rules")
def get_rules(_: str = Depends(verify_token)):
    rules = load_rules()
    return {
        "master_mode": rules.get("master_mode", "normal"),
        "target_country": rules.get("target_country", "DE,US,AT"),
        "delivery_mode": rules.get("delivery_mode", "redirect"),
        "jitter_enabled": bool(rules.get("jitter_enabled", False)),
        "jitter_safe_ratio_pct": rules.get("jitter_safe_ratio_pct", 30),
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
    jitter_enabled: Optional[bool] = None
    money_pages: Optional[list[str]] = None
    whitelist_ips: Optional[list[str]] = None


@app.post("/api/rules")
def update_rules(payload: RulesUpdatePayload, _: str = Depends(verify_token)):
    rules = load_rules()
    if payload.master_mode is not None:
        rules["master_mode"] = payload.master_mode
    if payload.target_country is not None:
        rules["target_country"] = payload.target_country.upper().strip()
    if payload.delivery_mode is not None:
        rules["delivery_mode"] = payload.delivery_mode
    if payload.jitter_enabled is not None:
        rules["jitter_enabled"] = payload.jitter_enabled
    if payload.money_pages is not None:
        rules["money_pages"] = [u.strip() for u in payload.money_pages if u.strip()]
    if payload.whitelist_ips is not None:
        rules["whitelist_ips"] = [ip.strip() for ip in payload.whitelist_ips if ip.strip()]
    save_rules(rules)
    return {"ok": True, "last_updated": rules["last_updated"]}


class QuickBlockPayload(BaseModel):
    kind: str   # "subnet" | "isp" | "referrer" | "whitelist"
    value: str


@app.post("/api/rules/quick-action")
def quick_rule_action(payload: QuickBlockPayload, _: str = Depends(verify_token)):
    rules = load_rules()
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

    save_rules(rules)
    return {"ok": True}


# ---------- Log Upload & Remote Sync ----------
@app.post("/api/logs/upload")
async def upload_log_csv(file: UploadFile = File(...), _: str = Depends(verify_token)):
    content = (await file.read()).decode("utf-8", errors="replace").lstrip("\ufeff")
    if "Timestamp" not in content or "Decision" not in content:
        raise HTTPException(status_code=400, detail="Invalid traffic log CSV format")
    LOG_FILE.write_text(content, encoding="utf-8")
    return {"ok": True}


class RemoteSyncPayload(BaseModel):
    log_url: str


@app.get("/api/remote/config")
def get_remote_config(_: str = Depends(verify_token)):
    if REMOTE_CFG_FILE.exists():
        return json.loads(REMOTE_CFG_FILE.read_text(encoding="utf-8"))
    return {"log_url": os.environ.get("REMOTE_LOG_URL", ""), "last_sync": ""}


@app.post("/api/remote/sync")
def sync_remote_log(payload: RemoteSyncPayload, _: str = Depends(verify_token)):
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
    LOG_FILE.write_text("".join(lines), encoding="utf-8")

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    REMOTE_CFG_FILE.write_text(json.dumps({"log_url": url, "last_sync": now_str}), encoding="utf-8")
    return {"ok": True, "rows": len(lines) - 1, "last_sync": now_str}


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
