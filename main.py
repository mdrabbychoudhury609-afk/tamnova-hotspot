import os
import hashlib
import base64
import urllib.parse
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from supabase import create_client, Client

app = FastAPI(title="Tamnova Wi-Fi Hotspot System")
templates = Jinja2Templates(directory="templates")

SUPABASE_URL = os.getenv("SUPABASE_URL", "")
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "")
FAS_KEY = os.getenv("FAS_KEY", "tamnova_secret_key_2026")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin1234")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY) if (SUPABASE_URL and SUPABASE_KEY) else None

@app.get("/health")
async def health_check():
    return {"status": "awake", "time": datetime.now(timezone.utc).isoformat()}

@app.get("/", response_class=HTMLResponse)
@app.get("/portal", response_class=HTMLResponse)
async def captive_portal(request: Request, fas: str = "", iv: str = ""):
    client_mac = "Unknown"
    client_ip = request.client.host if request.client else "Unknown"
    gateway_url = ""
    hid = ""

    if fas:
        try:
            decoded_params = base64.b64decode(fas).decode("utf-8")
            parsed = dict(urllib.parse.parse_qsl(decoded_params))
            client_mac = parsed.get("clientmac", client_mac)
            client_ip = parsed.get("clientip", client_ip)
            gateway_url = parsed.get("gatewayurl", "")
            hid = parsed.get("hid", "")
        except Exception:
            pass

    packages = []
    is_blocked = False
    if supabase:
        pkg_res = supabase.table("packages").select("*").eq("is_active", True).order("price").execute()
        packages = pkg_res.data or []
        if client_mac != "Unknown":
            sess_res = supabase.table("sessions").select("*").eq("mac_address", client_mac).order("created_at", desc=True).limit(1).execute()
            if sess_res.data and sess_res.data[0]["status"] == "blocked":
                is_blocked = True

    return templates.TemplateResponse("portal.html", {
        "request": request,
        "packages": packages,
        "client_mac": client_mac,
        "client_ip": client_ip,
        "gateway_url": gateway_url,
        "hid": hid,
        "is_blocked": is_blocked
    })

@app.post("/pay-demo")
async def process_demo_payment(
    package_id: int = Form(...),
    client_mac: str = Form(...),
    client_ip: str = Form(...),
    gateway_url: str = Form(""),
    hid: str = Form("")
):
    if not supabase:
        raise HTTPException(status_code=500, detail="Database not configured")

    pkg_res = supabase.table("packages").select("*").eq("id", package_id).single().execute()
    pkg = pkg_res.data
    if not pkg:
        raise HTTPException(status_code=404, detail="Package not found")

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=pkg["duration_minutes"])
    supabase.table("sessions").insert({
        "mac_address": client_mac,
        "ip_address": client_ip,
        "package_name": pkg["name"],
        "amount": pkg["price"],
        "status": "active",
        "expires_at": expires_at.isoformat()
    }).execute()

    if gateway_url and hid:
        token_raw = f"{hid}{FAS_KEY}".encode("utf-8")
        tok = hashlib.sha256(token_raw).hexdigest()
        session_sec = pkg["duration_minutes"] * 60
        auth_redirect = (
            f"{gateway_url}?tok={tok}"
            f"&sessionlength={session_sec}"
            f"&uploadrate={pkg['upload_kbps']}"
            f"&downloadrate={pkg['download_kbps']}"
        )
        return RedirectResponse(url=auth_redirect, status_code=303)

    return HTMLResponse(f"<h2>পেমেন্ট সফল! ({pkg['name']})</h2>")

@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request, pwd: str = ""):
    if pwd != ADMIN_PASSWORD:
        return HTMLResponse("""
            <form method="get" style="font-family:sans-serif;max-width:300px;margin:100px auto;text-align:center;">
                <h3>Tamnova Admin Login</h3>
                <input type="password" name="pwd" placeholder="Admin Password" style="padding:10px;width:100%;margin-bottom:10px;" required>
                <button type="submit" style="padding:10px 20px;background:#2563eb;color:#fff;border:none;width:100%;">Login</button>
            </form>
        """)

    packages = supabase.table("packages").select("*").order("id").execute().data if supabase else []
    sessions = supabase.table("sessions").select("*").order("created_at", desc=True).limit(50).execute().data if supabase else []
    total_income = sum(float(s["amount"]) for s in sessions if s["status"] != "blocked")

    return templates.TemplateResponse("admin.html", {
        "request": request,
        "packages": packages,
        "sessions": sessions,
        "total_income": total_income,
        "pwd": pwd
    })

@app.post("/admin/add-package")
async def add_package(
    pwd: str = Form(...),
    name: str = Form(...),
    price: float = Form(...),
    duration_minutes: int = Form(...),
    download_kbps: int = Form(0),
    upload_kbps: int = Form(0)
):
    if pwd != ADMIN_PASSWORD:
        raise HTTPException(status_code=403)
    supabase.table("packages").insert({
        "name": name,
        "price": price,
        "duration_minutes": duration_minutes,
        "download_kbps": download_kbps,
        "upload_kbps": upload_kbps
    }).execute()
    return RedirectResponse(url=f"/admin?pwd={pwd}", status_code=303)

@app.post("/admin/delete-package")
async def delete_package(pwd: str = Form(...), pkg_id: int = Form(...)):
    if pwd != ADMIN_PASSWORD:
        raise HTTPException(status_code=403)
    supabase.table("packages").delete().eq("id", pkg_id).execute()
    return RedirectResponse(url=f"/admin?pwd={pwd}", status_code=303)

@app.post("/admin/toggle-device")
async def toggle_device(pwd: str = Form(...), session_id: int = Form(...), new_status: str = Form(...)):
    if pwd != ADMIN_PASSWORD:
        raise HTTPException(status_code=403)
    supabase.table("sessions").update({"status": new_status}).eq("id", session_id).execute()
    return RedirectResponse(url=f"/admin?pwd={pwd}", status_code=303)
