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
HELPLINE_NUMBER = os.getenv("HELPLINE_NUMBER", "01700000000")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY) if (SUPABASE_URL and SUPABASE_KEY) else None

def format_validity_bn(minutes: int) -> str:
    if minutes % 1440 == 0:
        days = minutes // 1440
        return f"{days} দিন"
    if minutes % 60 == 0:
        hours = minutes // 60
        return f"{hours} ঘণ্টা"
    return f"{minutes} মিনিট"

@app.get("/health")
async def health_check():
    return {"status": "awake", "time": datetime.now(timezone.utc).isoformat()}

@app.get("/", response_class=HTMLResponse)
@app.get("/portal", response_class=HTMLResponse)
async def captive_portal(request: Request, fas: str = "", iv: str = "", renew: int = 0):
    print("FAS QUERY:", dict(request.query_params), flush=True)
    client_mac = "Unknown"
    client_ip = request.client.host if request.client else "Unknown"
    gateway_url = ""
    hid = ""

    if fas:
        try:
            fas_clean = fas.replace(" ", "+")
            fas_clean += "=" * (-len(fas_clean) % 4)
            decoded_params = base64.b64decode(fas_clean).decode("utf-8")
            parsed = {}
            for part in decoded_params.split(", "):
                if "=" in part:
                    k, v = part.split("=", 1)
                    parsed[k.strip()] = urllib.parse.unquote(v.strip())
            client_mac = parsed.get("clientmac", client_mac)
            client_ip = parsed.get("clientip", client_ip)
            gw_addr = parsed.get("gatewayaddress", "")
            gateway_url = f"http://{gw_addr}/opennds_auth/" if gw_addr else ""
            hid = parsed.get("hid", "")
            print("FAS PARSED:", client_mac, client_ip, gateway_url, flush=True)
        except Exception:
            pass

    packages = []
    is_blocked = False
    is_expired = False

    if supabase:
        pkg_res = supabase.table("packages").select("*").eq("is_active", True).order("price").execute()
        raw_packages = pkg_res.data or []
        for p in raw_packages:
            dl = int(p.get("download_kbps") or 0)
            p["data_label"] = "আনলিমিটেড" if dl == 0 else f"{round(dl / 1024, 1)} Mbps"
            p["validity_label"] = format_validity_bn(int(p.get("duration_minutes") or 60))
            packages.append(p)

        if client_mac != "Unknown":
            sess_res = (
                supabase.table("sessions")
                .select("*")
                .eq("mac_address", client_mac)
                .order("created_at", desc=True)
                .limit(1)
                .execute()
            )
            if sess_res.data:
                latest = sess_res.data[0]
                if latest.get("status") == "blocked":
                    is_blocked = True
                elif renew == 0 and latest.get("expires_at"):
                    try:
                        exp_str = latest["expires_at"].replace("Z", "+00:00")
                        exp_dt = datetime.fromisoformat(exp_str)
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        if datetime.now(timezone.utc) >= exp_dt:
                            is_expired = True
                    except Exception:
                        pass

    recommended = packages[:3]

    return templates.TemplateResponse("portal.html", {
        "request": request,
        "packages": packages,
        "recommended": recommended,
        "client_mac": client_mac,
        "client_ip": client_ip,
        "gateway_url": gateway_url,
        "hid": hid,
        "is_blocked": is_blocked,
        "is_expired": is_expired,
        "helpline": HELPLINE_NUMBER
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

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=int(pkg["duration_minutes"]))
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
        session_sec = int(pkg["duration_minutes"]) * 60
        auth_redirect = (
            f"{gateway_url}?tok={tok}"
            f"&sessionlength={session_sec}"
            f"&uploadrate={pkg['upload_kbps']}"
            f"&downloadrate={pkg['download_kbps']}"
        )
        return RedirectResponse(url=auth_redirect, status_code=303)

    return HTMLResponse(f"""
        <div style="font-family:sans-serif;text-align:center;padding:40px;">
            <h2>পেমেন্ট সফল হয়েছে!</h2>
            <p>প্যাকেজ: <b>{pkg['name']}</b></p>
            <p>মেয়াদ শেষ হবে: {expires_at.strftime('%Y-%m-%d %H:%M UTC')}</p>
        </div>
    """)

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
    price: str = Form(...),
    duration_days: str = Form(...),
    speed_mbps: str = Form("0")
):
    if pwd != ADMIN_PASSWORD:
        raise HTTPException(status_code=403)
    if not supabase:
        raise HTTPException(status_code=500, detail="Supabase is not connected")
    try:
        clean_price = float(price.strip())
        days_val = float(duration_days.strip())
        duration_minutes = max(1, int(round(days_val * 1440)))
        mbps_val = float(speed_mbps.strip()) if speed_mbps.strip() else 0.0
        download_kbps = int(round(mbps_val * 1024)) if mbps_val > 0 else 0
        upload_kbps = download_kbps
        supabase.table("packages").insert({
            "name": name.strip(),
            "price": clean_price,
            "duration_minutes": duration_minutes,
            "download_kbps": download_kbps,
            "upload_kbps": upload_kbps,
            "is_active": True
        }).execute()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Add package error: {str(e)}")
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
