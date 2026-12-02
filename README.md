# DistillFlow SaaS — Multi-Tenant OAuth Distillation Platform

A complete, production-ready multi-tenant SaaS application allowing administrators to sell subscription access (via License Keys) to clients who want to connect their own OAuth AI subscriptions (`Claude Max`) and run synthetic knowledge distillation pipelines.

## Key Features
- **Multi-Tenant Isolation**: Each subscriber has isolated OAuth nodes, usage counters, and distilled datasets.
- **Subscription Plans & License Key System**: Built-in `Free Trial`, `Starter`, `Pro`, and `Enterprise` plans with automatic quota enforcement.
- **Super Admin Console**: Issue license keys, view MRR metrics, upgrade/suspend users, and reset monthly quotas.
- **Round-Robin OAuth Load Balancer**: Automatically rotates distillation requests across all active OAuth nodes connected by the client.
- **JSONL Dataset Exporter**: One-click export formatted for fine-tuning open-weight models (Qwen, Llama, Mistral).

## Quick Start (Local)
```bash
pip install -r requirements.txt
python app.py
```
Open `http://localhost:8000` in your browser.
- **Default Admin Login**: `admin@distillflow.io` / `Admin@12345`

## Environment Variables
- `PORT`: Server port (defaults to `8000`, automatically detected on Render/Railway/Koyeb).
- `SECRET_KEY`: Secret key for signing authentication tokens.
- `ADMIN_EMAIL`: Initial super administrator email.
- `ADMIN_PASSWORD`: Initial super administrator password.
- `DB_PATH`: SQLite database file path (defaults to `distillflow_saas.db`).
