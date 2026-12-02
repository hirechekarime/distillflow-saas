import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta
from typing import List, Optional

import httpx
import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

# ==============================================================================
# Configuration & Environment Variables
# ==============================================================================
APP_TITLE = "DistillFlow SaaS — Multi-Tenant OAuth Distillation Platform"
DB_PATH = os.getenv("DB_PATH", "distillflow_saas.db")
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
USE_POSTGRES = DATABASE_URL.startswith("postgresql://")
SECRET_KEY = os.getenv("SECRET_KEY", "change-this-secret-key-in-production-9f8e7d6c5b4a")
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@distillflow.io").strip().lower()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "Admin@12345")

PLAN_LIMITS = {
    "free_trial": {"name": "Free Trial", "max_accounts": 1, "monthly_quota": 50, "price": 0},
    "starter": {"name": "Starter", "max_accounts": 3, "monthly_quota": 2000, "price": 29},
    "pro": {"name": "Pro", "max_accounts": 10, "monthly_quota": 25000, "price": 79},
    "enterprise": {"name": "Enterprise", "max_accounts": 50, "monthly_quota": 250000, "price": 199},
}

app = FastAPI(title=APP_TITLE)

# ==============================================================================
# Security & Token Utilities (Zero External C-Dependencies)
# ==============================================================================
def hash_password(password: str, salt: Optional[str] = None) -> str:
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, hex_dk = stored_hash.split("$", 1)
        check = hash_password(password, salt).split("$", 1)[1]
        return hmac.compare_digest(hex_dk, check)
    except Exception:
        return False


def create_access_token(user_id: str, role: str, expires_hours: int = 72) -> str:
    payload = {
        "uid": user_id,
        "role": role,
        "exp": int(time.time()) + expires_hours * 3600,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("utf-8")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), b64.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def decode_access_token(token: str) -> dict:
    try:
        b64, sig = token.split(".", 1)
        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), b64.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            raise ValueError("Invalid token signature")
        payload = json.loads(base64.urlsafe_b64decode(b64.encode("utf-8")).decode("utf-8"))
        if payload.get("exp", 0) < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Invalid or expired session: {exc}")


# ==============================================================================
# Database Initialization & Helpers
# ==============================================================================
try:
    from psycopg2.extras import RealDictCursor
except Exception:
    RealDictCursor = None


class _PGCursor:
    """Wraps a psycopg2 cursor so existing sqlite-style call sites work unchanged."""

    def __init__(self, cursor):
        self._cursor = cursor

    def execute(self, sql, params=()):
        self._cursor.execute(sql.replace("?", "%s"), tuple(params))
        return self

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()


class _PGConnection:
    """Wraps a psycopg2 connection with the sqlite3 connection interface used below."""

    def __init__(self, conn):
        self._conn = conn

    def cursor(self):
        return _PGCursor(self._conn.cursor(cursor_factory=RealDictCursor))

    def execute(self, sql, params=()):
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()


def get_db():
    if USE_POSTGRES:
        import psycopg2

        return _PGConnection(psycopg2.connect(DATABASE_URL))
    conn = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'client',
            plan TEXT NOT NULL DEFAULT 'free_trial',
            samples_used INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS license_keys (
            code TEXT PRIMARY KEY,
            plan TEXT NOT NULL,
            duration_days INTEGER NOT NULL DEFAULT 30,
            is_used INTEGER NOT NULL DEFAULT 0,
            used_by_email TEXT,
            created_at TEXT NOT NULL,
            used_at TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS oauth_accounts (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            label TEXT NOT NULL,
            provider TEXT NOT NULL,
            oauth_token TEXT NOT NULL,
            gateway_url TEXT NOT NULL,
            requests_count INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS distillation_records (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            account_used TEXT,
            model TEXT,
            system_prompt TEXT,
            user_prompt TEXT,
            teacher_response TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Seed Super Admin if not exists
    existing_admin = c.execute("SELECT id FROM users WHERE email = ?", (ADMIN_EMAIL,)).fetchone()
    if not existing_admin:
        admin_id = "usr_" + uuid.uuid4().hex[:10]
        now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        c.execute(
            "INSERT INTO users (id, full_name, email, password_hash, role, plan, samples_used, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (admin_id, "Platform Admin", ADMIN_EMAIL, hash_password(ADMIN_PASSWORD), "admin", "enterprise", 0, "active", now),
        )

    conn.commit()
    conn.close()


init_db()

# ==============================================================================
# Auth Dependencies
# ==============================================================================
def get_current_user(authorization: Optional[str] = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing authentication token")
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (payload["uid"],)).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    user_dict = dict(user)
    if user_dict["status"] != "active":
        raise HTTPException(status_code=403, detail="Your subscription account is suspended. Contact support.")
    return user_dict


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    return user


# ==============================================================================
# Pydantic Schemas
# ==============================================================================
class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=6, max_length=128)
    license_key: Optional[str] = None


class LoginRequest(BaseModel):
    email: str
    password: str


class RedeemKeyRequest(BaseModel):
    license_key: str


class AccountCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=80)
    provider: str = "Claude Max (OAuth)"
    oauth_token: str = Field(..., min_length=4)
    gateway_url: str = "http://localhost:8317/v1/chat/completions"


class DistillRequest(BaseModel):
    model: str = "claude-sonnet-4-6"
    system_prompt: str = "You are an expert reasoning assistant. Provide clear, step-by-step analytical answers."
    prompts: List[str]
    demo_mode: bool = True


class GenerateLicenseRequest(BaseModel):
    plan: str = "pro"
    count: int = Field(default=1, ge=1, le=50)
    duration_days: int = Field(default=30, ge=1, le=365)


class AdminUserUpdate(BaseModel):
    plan: Optional[str] = None
    status: Optional[str] = None
    reset_usage: bool = False


# Per-user round-robin rotation tracker
user_rotation_index: dict[str, int] = {}

# ==============================================================================
# Auth & Subscription Routes
# ==============================================================================
@app.post("/api/auth/register")
def register_user(req: RegisterRequest):
    email = req.email.strip().lower()
    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=400, detail="Email is already registered.")

    assigned_plan = "free_trial"
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

    if req.license_key and req.license_key.strip():
        code = req.license_key.strip().upper()
        lic = conn.execute("SELECT * FROM license_keys WHERE code = ?", (code,)).fetchone()
        if not lic:
            conn.close()
            raise HTTPException(status_code=400, detail="Invalid license key.")
        if lic["is_used"]:
            conn.close()
            raise HTTPException(status_code=400, detail="This license key has already been redeemed.")
        assigned_plan = lic["plan"]
        conn.execute(
            "UPDATE license_keys SET is_used = 1, used_by_email = ?, used_at = ? WHERE code = ?",
            (email, now, code),
        )

    user_id = "usr_" + uuid.uuid4().hex[:10]
    conn.execute(
        "INSERT INTO users (id, full_name, email, password_hash, role, plan, samples_used, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (user_id, req.full_name.strip(), email, hash_password(req.password), "client", assigned_plan, 0, "active", now),
    )
    conn.commit()
    conn.close()

    token = create_access_token(user_id, "client")
    return {"token": token, "plan": assigned_plan}


@app.post("/api/auth/login")
def login_user(req: LoginRequest):
    email = req.email.strip().lower()
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if user["status"] != "active":
        raise HTTPException(status_code=403, detail="Account is suspended. Contact platform administrator.")

    token = create_access_token(user["id"], user["role"])
    return {"token": token, "role": user["role"]}


@app.get("/api/me")
def get_profile(user: dict = Depends(get_current_user)):
    plan_info = PLAN_LIMITS.get(user["plan"], PLAN_LIMITS["free_trial"])
    conn = get_db()
    acc_count = conn.execute("SELECT COUNT(*) as c FROM oauth_accounts WHERE user_id = ?", (user["id"],)).fetchone()["c"]
    rec_count = conn.execute("SELECT COUNT(*) as c FROM distillation_records WHERE user_id = ?", (user["id"],)).fetchone()["c"]
    conn.close()

    return {
        "id": user["id"],
        "full_name": user["full_name"],
        "email": user["email"],
        "role": user["role"],
        "plan": user["plan"],
        "plan_details": plan_info,
        "samples_used": user["samples_used"],
        "accounts_count": acc_count,
        "records_count": rec_count,
        "status": user["status"],
    }


@app.post("/api/subscription/redeem")
def redeem_license(req: RedeemKeyRequest, user: dict = Depends(get_current_user)):
    code = req.license_key.strip().upper()
    conn = get_db()
    lic = conn.execute("SELECT * FROM license_keys WHERE code = ?", (code,)).fetchone()
    if not lic:
        conn.close()
        raise HTTPException(status_code=404, detail="License key not found.")
    if lic["is_used"]:
        conn.close()
        raise HTTPException(status_code=400, detail="License key has already been used.")

    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "UPDATE license_keys SET is_used = 1, used_by_email = ?, used_at = ? WHERE code = ?",
        (user["email"], now, code),
    )
    conn.execute(
        "UPDATE users SET plan = ?, samples_used = 0 WHERE id = ?",
        (lic["plan"], user["id"]),
    )
    conn.commit()
    conn.close()
    return {"status": "upgraded", "new_plan": lic["plan"]}


# ==============================================================================
# Tenant OAuth Account Pool Routes
# ==============================================================================
@app.get("/api/accounts")
def list_accounts(user: dict = Depends(get_current_user)):
    conn = get_db()
    rows = conn.execute(
        "SELECT id, label, provider, gateway_url, requests_count, status, created_at FROM oauth_accounts WHERE user_id = ? ORDER BY created_at DESC",
        (user["id"],),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/accounts")
def add_account(acc: AccountCreate, user: dict = Depends(get_current_user)):
    plan_info = PLAN_LIMITS.get(user["plan"], PLAN_LIMITS["free_trial"])
    conn = get_db()
    current_count = conn.execute("SELECT COUNT(*) as c FROM oauth_accounts WHERE user_id = ?", (user["id"],)).fetchone()["c"]
    if current_count >= plan_info["max_accounts"]:
        conn.close()
        raise HTTPException(
            status_code=403,
            detail=f"Plan limit reached ({plan_info['max_accounts']} OAuth nodes max on {plan_info['name']}). Upgrade your subscription.",
        )

    acc_id = "node_" + uuid.uuid4().hex[:8]
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO oauth_accounts (id, user_id, label, provider, oauth_token, gateway_url, requests_count, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, 'active', ?)",
        (acc_id, user["id"], acc.label.strip(), acc.provider.strip(), acc.oauth_token.strip(), acc.gateway_url.strip(), now),
    )
    conn.commit()
    conn.close()
    return {"status": "connected", "id": acc_id}


@app.delete("/api/accounts/{acc_id}")
def remove_account(acc_id: str, user: dict = Depends(get_current_user)):
    conn = get_db()
    conn.execute("DELETE FROM oauth_accounts WHERE id = ? AND user_id = ?", (acc_id, user["id"]))
    conn.commit()
    conn.close()
    return {"status": "deleted"}


# ==============================================================================
# Tenant Distillation Engine & Dataset Export
# ==============================================================================
@app.get("/api/records")
def list_records(user: dict = Depends(get_current_user)):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM distillation_records WHERE user_id = ? ORDER BY created_at DESC LIMIT 50",
        (user["id"],),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/distill")
async def run_distillation(req: DistillRequest, user: dict = Depends(get_current_user)):
    clean_prompts = [p.strip() for p in req.prompts if p.strip()]
    if not clean_prompts:
        raise HTTPException(status_code=400, detail="Please provide at least one valid prompt.")

    plan_info = PLAN_LIMITS.get(user["plan"], PLAN_LIMITS["free_trial"])
    remaining_quota = plan_info["monthly_quota"] - user["samples_used"]
    if len(clean_prompts) > remaining_quota:
        raise HTTPException(
            status_code=403,
            detail=f"Monthly quota exceeded. Remaining samples: {max(0, remaining_quota)}. Redeem a higher-tier license key to continue.",
        )

    conn = get_db()
    accounts = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM oauth_accounts WHERE user_id = ? AND status = 'active'", (user["id"],)
        ).fetchall()
    ]

    if not accounts and not req.demo_mode:
        conn.close()
        raise HTTPException(
            status_code=400,
            detail="No active OAuth accounts found in your pool. Connect an OAuth node or enable Simulation Mode.",
        )

    idx = user_rotation_index.get(user["id"], 0)
    results = []

    async with httpx.AsyncClient(timeout=60.0, trust_env=False) as client:
        for prompt_text in clean_prompts:
            if accounts:
                current_acc = accounts[idx % len(accounts)]
                idx += 1
                acc_label = current_acc["label"]
                acc_id = current_acc["id"]
            else:
                current_acc = None
                acc_label = "Sandbox-OAuth-Simulator"
                acc_id = None

            if req.demo_mode:
                await asyncio.sleep(0.25)
                teacher_output = (
                    f"[Teacher Trace | Model: {req.model} | OAuth Node: {acc_label}]\n"
                    f"Step 1 — Intent & Decomposition: Parsing prompt '{prompt_text[:65]}...'\n"
                    f"Step 2 — Chain-of-Thought Synthesis: Applying multi-step domain reasoning via {req.model}.\n"
                    f"Step 3 — Verified Output: Clean structured completion ready for student model fine-tuning."
                )
            else:
                try:
                    headers = {
                        "Authorization": f"Bearer {current_acc['oauth_token']}",
                        "Content-Type": "application/json",
                    }
                    payload = {
                        "model": req.model,
                        "messages": [
                            {"role": "system", "content": req.system_prompt},
                            {"role": "user", "content": prompt_text},
                        ],
                    }
                    resp = await client.post(current_acc["gateway_url"], headers=headers, json=payload)
                    resp.raise_for_status()
                    data = resp.json()
                    teacher_output = data["choices"][0]["message"]["content"]
                except Exception as exc:
                    teacher_output = f"[OAuth Gateway Error on {acc_label}]: {exc}"

            rec_id = "rec_" + uuid.uuid4().hex[:8]
            now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                "INSERT INTO distillation_records (id, user_id, account_used, model, system_prompt, user_prompt, teacher_response, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (rec_id, user["id"], acc_label, req.model, req.system_prompt, prompt_text, teacher_output, now),
            )
            if acc_id:
                conn.execute("UPDATE oauth_accounts SET requests_count = requests_count + 1 WHERE id = ?", (acc_id,))

            results.append({"id": rec_id, "account": acc_label, "prompt": prompt_text, "response": teacher_output})

    user_rotation_index[user["id"]] = idx
    conn.execute("UPDATE users SET samples_used = samples_used + ? WHERE id = ?", (len(results), user["id"]))
    conn.commit()
    conn.close()
    return {"processed": len(results), "results": results}


@app.get("/api/export")
def export_dataset(user: dict = Depends(get_current_user)):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM distillation_records WHERE user_id = ? ORDER BY created_at ASC",
        (user["id"],),
    ).fetchall()
    conn.close()

    lines = []
    for r in rows:
        item = {
            "messages": [
                {"role": "system", "content": r["system_prompt"]},
                {"role": "user", "content": r["user_prompt"]},
                {"role": "assistant", "content": r["teacher_response"]},
            ],
            "metadata": {
                "teacher_model": r["model"],
                "oauth_node": r["account_used"],
                "timestamp": r["created_at"],
            },
        }
        lines.append(json.dumps(item, ensure_ascii=False))

    return Response(
        content="\n".join(lines),
        media_type="application/jsonl",
        headers={"Content-Disposition": f"attachment; filename=distillflow_{user['id']}.jsonl"},
    )


# ==============================================================================
# Super Admin SaaS Management Routes
# ==============================================================================
@app.get("/api/admin/overview")
def admin_overview(admin: dict = Depends(require_admin)):
    conn = get_db()
    users = [
        dict(r)
        for r in conn.execute(
            "SELECT id, full_name, email, role, plan, samples_used, status, created_at FROM users ORDER BY created_at DESC"
        ).fetchall()
    ]
    licenses = [
        dict(r)
        for r in conn.execute("SELECT * FROM license_keys ORDER BY created_at DESC LIMIT 100").fetchall()
    ]
    total_records = conn.execute("SELECT COUNT(*) as c FROM distillation_records").fetchone()["c"]
    total_nodes = conn.execute("SELECT COUNT(*) as c FROM oauth_accounts").fetchone()["c"]
    conn.close()

    estimated_mrr = sum(PLAN_LIMITS.get(u["plan"], {}).get("price", 0) for u in users if u["role"] == "client" and u["status"] == "active")
    return {
        "kpis": {
            "total_clients": len([u for u in users if u["role"] == "client"]),
            "active_oauth_nodes": total_nodes,
            "total_distilled_samples": total_records,
            "estimated_mrr_usd": estimated_mrr,
        },
        "users": users,
        "licenses": licenses,
    }


@app.post("/api/admin/licenses")
def generate_licenses(req: GenerateLicenseRequest, admin: dict = Depends(require_admin)):
    if req.plan not in PLAN_LIMITS or req.plan == "free_trial":
        raise HTTPException(status_code=400, detail="Select a valid paid plan (starter, pro, enterprise).")

    conn = get_db()
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    generated = []
    prefix = req.plan.upper()[:4]

    for _ in range(req.count):
        code = f"DF-{prefix}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        conn.execute(
            "INSERT INTO license_keys (code, plan, duration_days, is_used, created_at) VALUES (?, ?, ?, 0, ?)",
            (code, req.plan, req.duration_days, now),
        )
        generated.append(code)

    conn.commit()
    conn.close()
    return {"generated": generated}


@app.patch("/api/admin/users/{target_user_id}")
def update_user_subscription(target_user_id: str, req: AdminUserUpdate, admin: dict = Depends(require_admin)):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not user:
        conn.close()
        raise HTTPException(status_code=404, detail="Target user not found.")

    if req.plan and req.plan in PLAN_LIMITS:
        conn.execute("UPDATE users SET plan = ? WHERE id = ?", (req.plan, target_user_id))
    if req.status in ("active", "suspended"):
        conn.execute("UPDATE users SET status = ? WHERE id = ?", (req.status, target_user_id))
    if req.reset_usage:
        conn.execute("UPDATE users SET samples_used = 0 WHERE id = ?", (target_user_id,))

    conn.commit()
    conn.close()
    return {"status": "updated"}


# ==============================================================================
# Full SaaS Frontend (Auth Portal + Client Workspace + Admin Console)
# ==============================================================================
HTML_APP = r"""<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DistillFlow SaaS — OAuth AI Distillation Cloud</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans antialiased">

  <!-- ==================== AUTHENTICATION SCREEN ==================== -->
  <div id="authScreen" class="min-h-screen flex items-center justify-center p-6">
    <div class="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-2xl space-y-6">
      <div class="text-center space-y-2">
        <div class="w-12 h-12 rounded-xl bg-indigo-600 mx-auto flex items-center justify-center font-extrabold text-xl shadow-lg shadow-indigo-500/30">DF</div>
        <h1 class="text-2xl font-bold tracking-tight">DistillFlow Cloud</h1>
        <p class="text-xs text-slate-400">Multi-Tenant OAuth Subscription Gateway & Distillation SaaS</p>
      </div>

      <!-- Tabs -->
      <div class="grid grid-cols-2 bg-slate-950 p-1 rounded-xl border border-slate-800">
        <button id="tabLogin" onclick="switchAuthTab('login')" class="py-2 text-xs font-semibold rounded-lg bg-indigo-600 text-white transition">Sign In</button>
        <button id="tabRegister" onclick="switchAuthTab('register')" class="py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition">Create Account</button>
      </div>

      <div id="authError" class="hidden bg-rose-500/10 border border-rose-500/40 text-rose-300 text-xs p-3 rounded-lg"></div>

      <!-- Login Form -->
      <form id="loginForm" class="space-y-4">
        <div>
          <label class="block text-xs text-slate-400 mb-1">Email Address</label>
          <input type="email" id="loginEmail" required placeholder="client@domain.com"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm focus:outline-none focus:border-indigo-500" />
        </div>
        <div>
          <label class="block text-xs text-slate-400 mb-1">Password</label>
          <input type="password" id="loginPassword" required placeholder="••••••••"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm focus:outline-none focus:border-indigo-500" />
        </div>
        <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-semibold py-2.5 rounded-xl text-sm transition">
          Sign In to Workspace
        </button>
      </form>

      <!-- Register Form -->
      <form id="registerForm" class="space-y-4 hidden">
        <div>
          <label class="block text-xs text-slate-400 mb-1">Full Name / Workspace Name</label>
          <input type="text" id="regName" required placeholder="Sayeef Khan"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm focus:outline-none focus:border-indigo-500" />
        </div>
        <div>
          <label class="block text-xs text-slate-400 mb-1">Email Address</label>
          <input type="email" id="regEmail" required placeholder="you@company.com"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm focus:outline-none focus:border-indigo-500" />
        </div>
        <div>
          <label class="block text-xs text-slate-400 mb-1">Password (Min 6 chars)</label>
          <input type="password" id="regPassword" required minlength="6" placeholder="••••••••"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm focus:outline-none focus:border-indigo-500" />
        </div>
        <div>
          <label class="block text-xs text-slate-400 mb-1">Subscription License Key <span class="text-slate-500">(Optional — leave blank for Free Trial)</span></label>
          <input type="text" id="regLicense" placeholder="DF-PRO-XXXX-XXXX"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm font-mono uppercase focus:outline-none focus:border-indigo-500" />
        </div>
        <button type="submit" class="w-full bg-emerald-600 hover:bg-emerald-500 text-white font-semibold py-2.5 rounded-xl text-sm transition">
          Activate Account
        </button>
      </form>

    </div>
  </div>

  <!-- ==================== MAIN SAAS DASHBOARD ==================== -->
  <div id="dashboardScreen" class="hidden">
    <!-- Top Navbar -->
    <header class="border-b border-slate-800 bg-slate-900/90 backdrop-blur sticky top-0 z-20">
      <div class="max-w-7xl mx-auto px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
        <div class="flex items-center gap-3">
          <div class="w-9 h-9 rounded-lg bg-indigo-600 flex items-center justify-center font-bold text-base">DF</div>
          <div>
            <div class="flex items-center gap-2">
              <span class="font-bold text-base">DistillFlow SaaS</span>
              <span id="navPlanBadge" class="text-[11px] bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 px-2 py-0.5 rounded-full uppercase font-semibold">PLAN</span>
            </div>
            <p id="navUserEmail" class="text-xs text-slate-400"></p>
          </div>
        </div>

        <div class="flex items-center gap-2">
          <button id="btnViewWorkspace" onclick="switchMainView('workspace')" class="bg-slate-800 text-white text-xs font-medium px-3.5 py-2 rounded-lg">
            Distillation Studio
          </button>
          <button id="btnViewAdmin" onclick="switchMainView('admin')" class="hidden bg-amber-500/20 text-amber-300 border border-amber-500/30 hover:bg-amber-500/30 text-xs font-semibold px-3.5 py-2 rounded-lg">
            Super Admin Panel
          </button>
          <button onclick="downloadDataset()" class="bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium px-3.5 py-2 rounded-lg transition">
            Export JSONL
          </button>
          <button onclick="logout()" class="bg-slate-800 hover:bg-rose-600/80 text-slate-300 hover:text-white text-xs font-medium px-3 py-2 rounded-lg transition">
            Logout
          </button>
        </div>
      </div>
    </header>

    <!-- Subscription Quota & License Bar -->
    <div class="bg-slate-900/50 border-b border-slate-800/80">
      <div class="max-w-7xl mx-auto px-6 py-3 flex flex-wrap items-center justify-between gap-4">
        <div class="flex items-center gap-6 text-xs">
          <div>
            <span class="text-slate-400">Monthly Distillation Quota:</span>
            <span id="quotaText" class="font-semibold text-white ml-1">0 / 0</span>
          </div>
          <div>
            <span class="text-slate-400">OAuth Slots Used:</span>
            <span id="slotsText" class="font-semibold text-white ml-1">0 / 0</span>
          </div>
        </div>

        <form id="redeemForm" class="flex items-center gap-2">
          <input type="text" id="redeemInput" placeholder="Enter License Key (DF-PRO-...)" required
            class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs font-mono uppercase focus:outline-none focus:border-indigo-500" />
          <button type="submit" class="bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold px-3 py-1.5 rounded-lg">
            Upgrade Plan
          </button>
        </form>
      </div>
    </div>

    <!-- ==================== CLIENT WORKSPACE VIEW ==================== -->
    <main id="workspaceView" class="max-w-7xl mx-auto px-6 py-8 grid grid-cols-1 lg:grid-cols-12 gap-8">
      <!-- Left: OAuth Account Pool -->
      <section class="lg:col-span-5 space-y-6">
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
          <h2 class="text-base font-semibold mb-1">1. Connect OAuth Subscriptions</h2>
          <p class="text-xs text-slate-400 mb-4">Plug in Claude Max OAuth session keys or compatible OAuth proxy nodes for automated Round-Robin load balancing.</p>

          <form id="accountForm" class="space-y-3">
            <div>
              <label class="block text-xs text-slate-400 mb-1">Node Label</label>
              <input type="text" id="accLabel" placeholder="e.g., Claude-Max-Account-01" required
                class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-indigo-500" />
            </div>
            <div>
              <label class="block text-xs text-slate-400 mb-1">OAuth Session Token</label>
              <input type="password" id="accToken" placeholder="sk-ant-oat01-..." required
                class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-indigo-500" />
            </div>
            <div>
              <label class="block text-xs text-slate-400 mb-1">OAuth Gateway URL</label>
              <input type="text" id="accUrl" value="http://localhost:8317/v1/chat/completions" required
                class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-300 focus:outline-none focus:border-indigo-500" />
            </div>
            <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-medium py-2.5 rounded-lg text-sm transition">
              + Add OAuth Node to Pool
            </button>
          </form>
        </div>

        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
          <h3 class="text-sm font-semibold mb-3">Your Active OAuth Pool</h3>
          <div id="accountsList" class="space-y-3"></div>
        </div>
      </section>

      <!-- Right: Distillation Runner -->
      <section class="lg:col-span-7 space-y-6">
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h2 class="text-base font-semibold">2. Synthetic Knowledge Distillation</h2>
              <p class="text-xs text-slate-400">Generate teacher reasoning datasets across your OAuth pool.</p>
            </div>
            <label class="flex items-center gap-2 text-xs bg-slate-950 border border-slate-700 px-3 py-1.5 rounded-lg cursor-pointer">
              <input type="checkbox" id="demoMode" checked class="accent-indigo-500" />
              <span>Simulation / Demo Mode</span>
            </label>
          </div>

          <div class="space-y-4">
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label class="block text-xs text-slate-400 mb-1">Teacher Model</label>
                <select id="modelSelect" class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm">
                  <option value="claude-opus-4-6">Claude Opus 4.6 (Max Tier)</option>
                  <option value="claude-sonnet-4-6" selected>Claude Sonnet 4.6 (Balanced)</option>
                  <option value="claude-haiku-4-5">Claude Haiku 4.5 (High Throughput)</option>
                </select>
              </div>
              <div>
                <label class="block text-xs text-slate-400 mb-1">System Prompt</label>
                <input type="text" id="sysPrompt" value="Think step-by-step and provide structured analytical reasoning."
                  class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm" />
              </div>
            </div>

            <div>
              <div class="flex items-center justify-between mb-1">
                <label class="text-xs text-slate-400">Seed Prompts (One prompt per line)</label>
                <label class="text-xs text-indigo-400 hover:text-indigo-300 cursor-pointer">
                  Upload .TXT file
                  <input type="file" id="promptFile" accept=".txt" class="hidden" onchange="loadPromptFile(event)" />
                </label>
              </div>
              <textarea id="promptsInput" rows="5"
                class="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-sm font-mono focus:outline-none focus:border-indigo-500">Explain dynamic programming with a clean Python implementation.
Derive the time complexity of quicksort in best, average, and worst cases.
Design a zero-trust authentication flow for microservices.</textarea>
            </div>

            <button id="runBtn" onclick="startDistillation()"
              class="w-full bg-gradient-to-r from-indigo-600 to-violet-600 hover:from-indigo-500 hover:to-violet-500 text-white font-semibold py-3 rounded-xl text-sm shadow-lg transition">
              Run Batch Distillation
            </button>
            <p id="statusMsg" class="text-xs text-center text-indigo-300 hidden"></p>
          </div>
        </div>

        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
          <h3 class="text-sm font-semibold mb-4">3. Your Distilled Training Dataset</h3>
          <div id="recordsList" class="space-y-3 max-h-[420px] overflow-y-auto pr-1"></div>
        </div>
      </section>
    </main>

    <!-- ==================== SUPER ADMIN PANEL VIEW ==================== -->
    <main id="adminView" class="hidden max-w-7xl mx-auto px-6 py-8 space-y-8">
      <!-- KPI Cards -->
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <p class="text-xs text-slate-400">Total Paying & Trial Clients</p>
          <p id="kpiClients" class="text-2xl font-bold mt-1">0</p>
        </div>
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <p class="text-xs text-slate-400">Estimated Monthly Revenue</p>
          <p id="kpiMrr" class="text-2xl font-bold text-emerald-400 mt-1">$0</p>
        </div>
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <p class="text-xs text-slate-400">Connected OAuth Nodes</p>
          <p id="kpiNodes" class="text-2xl font-bold text-indigo-400 mt-1">0</p>
        </div>
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <p class="text-xs text-slate-400">Total Distilled Samples</p>
          <p id="kpiSamples" class="text-2xl font-bold mt-1">0</p>
        </div>
      </div>

      <!-- License Key Generator -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-8">
        <div class="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
          <h2 class="text-base font-semibold">Generate Client License Keys</h2>
          <p class="text-xs text-slate-400">Create subscription keys to sell on Telegram, Facebook, SellPass, or direct invoice.</p>
          <form id="licenseGenForm" class="space-y-3">
            <div>
              <label class="block text-xs text-slate-400 mb-1">Subscription Tier</label>
              <select id="licPlan" class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm">
                <option value="starter">Starter ($29/mo — 3 OAuth Nodes, 2,000 Samples)</option>
                <option value="pro" selected>Pro ($79/mo — 10 OAuth Nodes, 25,000 Samples)</option>
                <option value="enterprise">Enterprise ($199/mo — 50 OAuth Nodes, 250,000 Samples)</option>
              </select>
            </div>
            <div>
              <label class="block text-xs text-slate-400 mb-1">Number of Keys to Generate</label>
              <input type="number" id="licCount" value="3" min="1" max="50"
                class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm" />
            </div>
            <button type="submit" class="w-full bg-amber-600 hover:bg-amber-500 text-white font-semibold py-2.5 rounded-xl text-sm transition">
              Generate Subscription Keys
            </button>
          </form>
        </div>

        <div class="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-2xl p-6">
          <h3 class="text-sm font-semibold mb-3">Issued License Keys</h3>
          <div id="licensesList" class="space-y-2 max-h-[280px] overflow-y-auto"></div>
        </div>
      </div>

      <!-- Client Management Table -->
      <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 overflow-x-auto">
        <h3 class="text-base font-semibold mb-4">Registered Subscribers & Quota Control</h3>
        <table class="w-full text-left text-xs">
          <thead class="border-b border-slate-800 text-slate-400">
            <tr>
              <th class="pb-3">Client</th>
              <th class="pb-3">Plan</th>
              <th class="pb-3">Usage</th>
              <th class="pb-3">Status</th>
              <th class="pb-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody id="adminUsersTable" class="divide-y divide-slate-800/70"></tbody>
        </table>
      </div>
    </main>
  </div>

  <script>
    let authToken = localStorage.getItem('df_token') || '';
    let currentUser = null;

    function escapeHtml(str) {
      return String(str).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
    }

    async function apiFetch(url, options = {}) {
      const headers = options.headers || {};
      if (authToken) headers['Authorization'] = `Bearer ${authToken}`;
      if (options.body && !(options.body instanceof FormData)) {
        headers['Content-Type'] = 'application/json';
      }
      const res = await fetch(url, { ...options, headers });
      if (res.status === 401) {
        logout();
        throw new Error('Session expired. Please sign in again.');
      }
      return res;
    }

    function switchAuthTab(tab) {
      document.getElementById('authError').classList.add('hidden');
      if (tab === 'login') {
        document.getElementById('loginForm').classList.remove('hidden');
        document.getElementById('registerForm').classList.add('hidden');
        document.getElementById('tabLogin').className = 'py-2 text-xs font-semibold rounded-lg bg-indigo-600 text-white transition';
        document.getElementById('tabRegister').className = 'py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition';
      } else {
        document.getElementById('loginForm').classList.add('hidden');
        document.getElementById('registerForm').classList.remove('hidden');
        document.getElementById('tabRegister').className = 'py-2 text-xs font-semibold rounded-lg bg-indigo-600 text-white transition';
        document.getElementById('tabLogin').className = 'py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition';
      }
    }

    document.getElementById('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('authError');
      errBox.classList.add('hidden');
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          email: document.getElementById('loginEmail').value,
          password: document.getElementById('loginPassword').value
        })
      });
      const data = await res.json();
      if (!res.ok) {
        errBox.innerText = data.detail || 'Login failed';
        errBox.classList.remove('hidden');
        return;
      }
      authToken = data.token;
      localStorage.setItem('df_token', authToken);
      initApp();
    });

    document.getElementById('registerForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('authError');
      errBox.classList.add('hidden');
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          full_name: document.getElementById('regName').value,
          email: document.getElementById('regEmail').value,
          password: document.getElementById('regPassword').value,
          license_key: document.getElementById('regLicense').value
        })
      });
      const data = await res.json();
      if (!res.ok) {
        errBox.innerText = data.detail || 'Registration failed';
        errBox.classList.remove('hidden');
        return;
      }
      authToken = data.token;
      localStorage.setItem('df_token', authToken);
      initApp();
    });

    function logout() {
      authToken = '';
      localStorage.removeItem('df_token');
      document.getElementById('dashboardScreen').classList.add('hidden');
      document.getElementById('authScreen').classList.remove('hidden');
    }

    function switchMainView(view) {
      if (view === 'admin') {
        document.getElementById('workspaceView').classList.add('hidden');
        document.getElementById('adminView').classList.remove('hidden');
        loadAdminData();
      } else {
        document.getElementById('adminView').classList.add('hidden');
        document.getElementById('workspaceView').classList.remove('hidden');
      }
    }

    async function initApp() {
      if (!authToken) return;
      try {
        const res = await apiFetch('/api/me');
        if (!res.ok) return logout();
        currentUser = await res.json();

        document.getElementById('authScreen').classList.add('hidden');
        document.getElementById('dashboardScreen').classList.remove('hidden');

        document.getElementById('navPlanBadge').innerText = currentUser.plan_details.name;
        document.getElementById('navUserEmail').innerText = `${currentUser.full_name} (${currentUser.email})`;
        document.getElementById('quotaText').innerText = `${currentUser.samples_used} / ${currentUser.plan_details.monthly_quota}`;
        document.getElementById('slotsText').innerText = `${currentUser.accounts_count} / ${currentUser.plan_details.max_accounts}`;

        if (currentUser.role === 'admin') {
          document.getElementById('btnViewAdmin').classList.remove('hidden');
        } else {
          document.getElementById('btnViewAdmin').classList.add('hidden');
        }

        loadAccounts();
        loadRecords();
      } catch (e) {
        logout();
      }
    }

    document.getElementById('redeemForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const code = document.getElementById('redeemInput').value;
      const res = await apiFetch('/api/subscription/redeem', {
        method: 'POST',
        body: JSON.stringify({ license_key: code })
      });
      const data = await res.json();
      if (!res.ok) return alert(data.detail || 'Invalid license key');
      document.getElementById('redeemInput').value = '';
      alert(`Subscription upgraded to ${data.new_plan.toUpperCase()}!`);
      initApp();
    });

    async function loadAccounts() {
      const res = await apiFetch('/api/accounts');
      const data = await res.json();
      const container = document.getElementById('accountsList');
      if (!data.length) {
        container.innerHTML = `<p class="text-xs text-slate-500 text-center py-4">No OAuth nodes connected yet.</p>`;
        return;
      }
      container.innerHTML = data.map(acc => `
        <div class="flex items-center justify-between bg-slate-950 border border-slate-800 p-3 rounded-xl">
          <div>
            <div class="flex items-center gap-2">
              <span class="w-2 h-2 rounded-full bg-emerald-400"></span>
              <span class="text-sm font-medium">${escapeHtml(acc.label)}</span>
            </div>
            <p class="text-[11px] text-slate-400 mt-0.5">${escapeHtml(acc.provider)} • Requests: ${acc.requests_count}</p>
          </div>
          <button onclick="deleteAccount('${acc.id}')" class="text-xs text-rose-400 hover:text-rose-300 px-2 py-1">Remove</button>
        </div>
      `).join('');
    }

    document.getElementById('accountForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const res = await apiFetch('/api/accounts', {
        method: 'POST',
        body: JSON.stringify({
          label: document.getElementById('accLabel').value,
          oauth_token: document.getElementById('accToken').value,
          gateway_url: document.getElementById('accUrl').value
        })
      });
      const data = await res.json();
      if (!res.ok) return alert(data.detail || 'Could not add node');
      document.getElementById('accLabel').value = '';
      document.getElementById('accToken').value = '';
      initApp();
    });

    async function deleteAccount(id) {
      await apiFetch(`/api/accounts/${id}`, { method: 'DELETE' });
      initApp();
    }

    function loadPromptFile(event) {
      const file = event.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = (e) => {
        document.getElementById('promptsInput').value = e.target.result;
      };
      reader.readAsText(file);
    }

    async function loadRecords() {
      const res = await apiFetch('/api/records');
      const data = await res.json();
      const container = document.getElementById('recordsList');
      if (!data.length) {
        container.innerHTML = `<p class="text-xs text-slate-500 text-center py-6">No distilled samples generated yet.</p>`;
        return;
      }
      container.innerHTML = data.map(r => `
        <div class="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-2">
          <div class="flex items-center justify-between text-[11px] text-slate-400">
            <span class="text-indigo-400 font-medium">${escapeHtml(r.model)}</span>
            <span>Node: ${escapeHtml(r.account_used)} • ${escapeHtml(r.created_at)}</span>
          </div>
          <p class="text-xs font-semibold text-slate-200">Prompt: ${escapeHtml(r.user_prompt)}</p>
          <pre class="text-xs text-slate-300 bg-slate-900 p-2.5 rounded-lg whitespace-pre-wrap font-mono">${escapeHtml(r.teacher_response)}</pre>
        </div>
      `).join('');
    }

    async function startDistillation() {
      const btn = document.getElementById('runBtn');
      const status = document.getElementById('statusMsg');
      const prompts = document.getElementById('promptsInput').value.split('\n').filter(p => p.trim());
      if (!prompts.length) return alert('Enter at least one seed prompt.');

      btn.disabled = true;
      btn.innerText = 'Running Distillation Pipeline...';
      status.classList.remove('hidden');
      status.innerText = `Processing ${prompts.length} prompts...`;

      try {
        const res = await apiFetch('/api/distill', {
          method: 'POST',
          body: JSON.stringify({
            model: document.getElementById('modelSelect').value,
            system_prompt: document.getElementById('sysPrompt').value,
            prompts: prompts,
            demo_mode: document.getElementById('demoMode').checked
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Batch failed');
        status.innerText = `Success! Generated ${data.processed} distilled samples.`;
        initApp();
      } catch (err) {
        status.innerText = `Error: ${err.message}`;
      } finally {
        btn.disabled = false;
        btn.innerText = 'Run Batch Distillation';
      }
    }

    async function downloadDataset() {
      const res = await apiFetch('/api/export');
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `distillflow_dataset.jsonl`;
      a.click();
    }

    // ==================== ADMIN FUNCTIONS ====================
    async function loadAdminData() {
      const res = await apiFetch('/api/admin/overview');
      if (!res.ok) return;
      const data = await res.json();

      document.getElementById('kpiClients').innerText = data.kpis.total_clients;
      document.getElementById('kpiMrr').innerText = `$${data.kpis.estimated_mrr_usd}`;
      document.getElementById('kpiNodes').innerText = data.kpis.active_oauth_nodes;
      document.getElementById('kpiSamples').innerText = data.kpis.total_distilled_samples;

      document.getElementById('licensesList').innerHTML = data.licenses.map(l => `
        <div class="flex items-center justify-between bg-slate-950 border border-slate-800 px-3 py-2 rounded-lg text-xs">
          <div>
            <span class="font-mono font-bold text-amber-300">${escapeHtml(l.code)}</span>
            <span class="ml-2 text-slate-400 uppercase">[${escapeHtml(l.plan)}]</span>
          </div>
          <span class="${l.is_used ? 'text-slate-500' : 'text-emerald-400 font-medium'}">
            ${l.is_used ? `Redeemed by ${escapeHtml(l.used_by_email)}` : 'Available'}
          </span>
        </div>
      `).join('');

      document.getElementById('adminUsersTable').innerHTML = data.users.map(u => `
        <tr>
          <td class="py-3">
            <div class="font-medium text-slate-200">${escapeHtml(u.full_name)}</div>
            <div class="text-slate-400">${escapeHtml(u.email)}</div>
          </td>
          <td class="py-3 uppercase font-semibold text-indigo-300">${escapeHtml(u.plan)}</td>
          <td class="py-3">${u.samples_used} samples</td>
          <td class="py-3">
            <span class="px-2 py-0.5 rounded-full ${u.status === 'active' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'}">
              ${escapeHtml(u.status)}
            </span>
          </td>
          <td class="py-3 text-right space-x-2">
            <button onclick="adminUpdateUser('${u.id}', {plan: 'pro'})" class="text-indigo-400 hover:underline">Set Pro</button>
            <button onclick="adminUpdateUser('${u.id}', {reset_usage: true})" class="text-emerald-400 hover:underline">Reset Quota</button>
            <button onclick="adminUpdateUser('${u.id}', {status: '${u.status === 'active' ? 'suspended' : 'active'}'})" class="text-rose-400 hover:underline">
              ${u.status === 'active' ? 'Suspend' : 'Activate'}
            </button>
          </td>
        </tr>
      `).join('');
    }

    document.getElementById('licenseGenForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const res = await apiFetch('/api/admin/licenses', {
        method: 'POST',
        body: JSON.stringify({
          plan: document.getElementById('licPlan').value,
          count: parseInt(document.getElementById('licCount').value, 10)
        })
      });
      if (res.ok) loadAdminData();
    });

    async function adminUpdateUser(uid, payload) {
      await apiFetch(`/api/admin/users/${uid}`, {
        method: 'PATCH',
        body: JSON.stringify(payload)
      });
      loadAdminData();
    }

    initApp();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def serve_spa():
    return HTML_APP


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "DistillFlow SaaS"}


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
