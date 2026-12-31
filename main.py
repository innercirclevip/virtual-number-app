import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import uvicorn
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

load_dotenv()

# ---------------------------------------------------------------------------
# Configuration & Environment
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
STORE_FILE = DATA_DIR / "app_store.json"

APP_PIN = os.getenv("APP_PIN", "1524").strip()
AUTH_SECRET = os.getenv("AUTH_SECRET", "change-me-in-render-secret").strip()
TELNYX_API_KEY = os.getenv("TELNYX_API_KEY", "").strip()
TELNYX_FROM_NUMBER = os.getenv("TELNYX_FROM_NUMBER", "+12024577154").strip()
TELNYX_CONNECTION_ID = os.getenv("TELNYX_CONNECTION_ID", "").strip()
TELNYX_CREDENTIAL_CONNECTION_ID = os.getenv("TELNYX_CREDENTIAL_CONNECTION_ID", "").strip()
TELNYX_MESSAGING_PROFILE_ID = os.getenv("TELNYX_MESSAGING_PROFILE_ID", "").strip()

app = FastAPI(title="Virtual Number & Client Help Portal", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Aura AI backend safely if aura_server.py exists
try:
    import aura_server  # type: ignore

    aura_app = getattr(aura_server, "app", None)
    if aura_app is not None:
        app.mount("/aura", aura_app)
except Exception as _aura_err:
    print(f"[INFO] aura_server not mounted: {_aura_err}")

# ---------------------------------------------------------------------------
# Simple JSON Persistence (Safe across restarts on local / disk)
# ---------------------------------------------------------------------------
def _default_store() -> Dict[str, Any]:
    return {
        "pin": APP_PIN,
        "messages": [],
        "contacts": [],
        "calls": [],
        "portal": {
            "default": {
                "access_code": "US-COMP-88291-B",
                "pending_amount": "$0.00",
                "messages": [
                    {
                        "sender": "agent",
                        "body": "Hello customer, please present your customer ID code so we can assist you. Once you upload your ID code, we will connect you right away.",
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    }
                ],
            }
        },
    }


def load_store() -> Dict[str, Any]:
    if not STORE_FILE.exists():
        data = _default_store()
        save_store(data)
        return data
    try:
        with open(STORE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if "pin" not in data:
            data["pin"] = APP_PIN
        data.setdefault("messages", [])
        data.setdefault("contacts", [])
        data.setdefault("calls", [])
        data.setdefault("portal", _default_store()["portal"])
        return data
    except Exception:
        return _default_store()


def save_store(data: Dict[str, Any]) -> None:
    try:
        with open(STORE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"[WARN] Could not save store: {e}")


# ---------------------------------------------------------------------------
# Auth Helpers
# ---------------------------------------------------------------------------
def make_token(pin: str) -> str:
    payload = f"{int(time.time())}:{pin}"
    sig = hmac.new(AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    raw = f"{payload}:{sig}".encode()
    return base64.urlsafe_b64encode(raw).decode()


def verify_token(token: str) -> bool:
    try:
        decoded = base64.urlsafe_b64decode(token.encode()).decode()
        ts_str, pin, sig = decoded.split(":", 2)
        payload = f"{ts_str}:{pin}"
        expected = hmac.new(AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def verify_auth(authorization: Optional[str] = Header(default=None)) -> bool:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized. Please unlock with your PIN.")
    token = authorization.split(" ", 1)[1].strip()
    if not verify_token(token):
        raise HTTPException(status_code=401, detail="Invalid or expired session token.")
    return True


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    pin: str


class UpdatePinRequest(BaseModel):
    new_pin: str


class SendSmsRequest(BaseModel):
    to: str
    subject: Optional[str] = ""
    body: str


class SendWhatsAppRequest(BaseModel):
    to: str
    body: str


class ContactRequest(BaseModel):
    name: str
    number: str


class OutboundCallRequest(BaseModel):
    to: str


class CallControlRequest(BaseModel):
    call_control_id: Optional[str] = ""


class PortalMessageRequest(BaseModel):
    client_id: str = "default"
    sender: str = "client"
    body: str


class PortalAmountRequest(BaseModel):
    client_id: str = "default"
    pending_amount: str


class PortalCodeRequest(BaseModel):
    client_id: str = "default"
    access_code: str


# ---------------------------------------------------------------------------
# Health & Auth Endpoints
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "status": "ok",
        "from_number": TELNYX_FROM_NUMBER,
        "telnyx_configured": bool(TELNYX_API_KEY),
        "webrtc_configured": bool(TELNYX_CREDENTIAL_CONNECTION_ID),
        "time": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/auth/login")
def login(req: LoginRequest):
    store = load_store()
    expected_pin = str(store.get("pin", APP_PIN)).strip()
    entered_pin = str(req.pin or "").strip()
    if not entered_pin or entered_pin != expected_pin:
        raise HTTPException(status_code=401, detail="Invalid PIN. Please try again.")
    token = make_token(expected_pin)
    return {"ok": True, "token": token, "from_number": TELNYX_FROM_NUMBER}


@app.post("/api/auth/pin")
def update_pin(req: UpdatePinRequest, _auth: bool = Depends(verify_auth)):
    new_pin = req.new_pin.strip()
    if len(new_pin) < 4:
        raise HTTPException(status_code=400, detail="PIN must be at least 4 digits.")
    store = load_store()
    store["pin"] = new_pin
    save_store(store)
    return {"ok": True, "message": "PIN updated."}


# ---------------------------------------------------------------------------
# Telnyx WebRTC Token
# ---------------------------------------------------------------------------
@app.get("/api/telnyx/webrtc-token")
async def get_webrtc_token(_auth: bool = Depends(verify_auth)):
    if not TELNYX_API_KEY or not TELNYX_CREDENTIAL_CONNECTION_ID:
        raise HTTPException(
            status_code=400,
            detail="TELNYX_API_KEY or TELNYX_CREDENTIAL_CONNECTION_ID is not set in Render.",
        )
    url = "https://api.telnyx.com/v2/telephony_credentials"
    headers = {
        "Authorization": f"Bearer {TELNYX_API_KEY}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=15) as client:
        create_res = await client.post(
            url,
            headers=headers,
            json={"connection_id": TELNYX_CREDENTIAL_CONNECTION_ID},
        )
        if create_res.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Telnyx credential error: {create_res.text}")
        cred_id = create_res.json()["data"]["id"]
        token_res = await client.post(f"{url}/{cred_id}/token", headers=headers)
        if token_res.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Telnyx token error: {token_res.text}")
        return {"token": token_res.text.strip(), "from_number": TELNYX_FROM_NUMBER}


# ---------------------------------------------------------------------------
# Contacts Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/contacts")
def list_contacts(_auth: bool = Depends(verify_auth)):
    store = load_store()
    return {"contacts": store.get("contacts", [])}


@app.post("/api/contacts")
def add_contact(req: ContactRequest, _auth: bool = Depends(verify_auth)):
    name = req.name.strip()
    number = req.number.strip()
    if not name or not number:
        raise HTTPException(status_code=400, detail="Name and phone number are required.")
    store = load_store()
    contact = {"id": secrets.token_hex(4), "name": name, "number": number}
    store["contacts"].append(contact)
    save_store(store)
    return {"ok": True, "contact": contact}


@app.delete("/api/contacts/{contact_id}")
def delete_contact(contact_id: str, _auth: bool = Depends(verify_auth)):
    store = load_store()
    store["contacts"] = [c for c in store.get("contacts", []) if c.get("id") != contact_id]
    save_store(store)
    return {"ok": True}


# ---------------------------------------------------------------------------
# SMS Endpoints (with Subject Support)
# ---------------------------------------------------------------------------
@app.get("/api/messages")
def get_messages(_auth: bool = Depends(verify_auth)):
    store = load_store()
    msgs = store.get("messages", [])
    return {"messages": list(reversed(msgs[-500:]))}


@app.post("/api/messages/send")
async def send_sms(req: SendSmsRequest, _auth: bool = Depends(verify_auth)):
    to_number = req.to.strip()
    subject = (req.subject or "").strip()
    body = req.body.strip()
    if not to_number or not body:
        raise HTTPException(status_code=400, detail="Destination number and message body are required.")

    full_text = f"[{subject}]\n{body}" if subject else body

    if not TELNYX_API_KEY:
        raise HTTPException(status_code=400, detail="TELNYX_API_KEY is not configured.")

    payload: Dict[str, Any] = {
        "from": TELNYX_FROM_NUMBER,
        "to": to_number,
        "text": full_text,
    }
    if TELNYX_MESSAGING_PROFILE_ID:
        payload["messaging_profile_id"] = TELNYX_MESSAGING_PROFILE_ID

    async with httpx.AsyncClient(timeout=20) as client:
        res = await client.post(
            "https://api.telnyx.com/v2/messages",
            headers={
                "Authorization": f"Bearer {TELNYX_API_KEY}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        if res.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Telnyx SMS error: {res.text}")

    record = {
        "id": secrets.token_hex(6),
        "direction": "outbound",
        "from": TELNYX_FROM_NUMBER,
        "to": to_number,
        "subject": subject,
        "body": body,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    store = load_store()
    store["messages"].append(record)
    save_store(store)
    return {"ok": True, "message": record}


@app.post("/api/whatsapp/send")
async def send_whatsapp(req: SendWhatsAppRequest, _auth: bool = Depends(verify_auth)):
    to_number = req.to.strip()
    body = req.body.strip()
    if not to_number or not body:
        raise HTTPException(status_code=400, detail="Destination number and message body are required.")

    if not TELNYX_API_KEY:
        raise HTTPException(status_code=400, detail="TELNYX_API_KEY is not configured.")

    payload: Dict[str, Any] = {
        "from": TELNYX_FROM_NUMBER,
        "to": to_number,
        "type": "WHATSAPP",
        "text": body,
    }
    if TELNYX_MESSAGING_PROFILE_ID:
        payload["messaging_profile_id"] = TELNYX_MESSAGING_PROFILE_ID

    async with httpx.AsyncClient(timeout=20) as client:
        res = await client.post(
            "https://api.telnyx.com/v2/messages",
            headers={
                "Authorization": f"Bearer {TELNYX_API_KEY}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        if res.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Telnyx WhatsApp error: {res.text}")

    record = {
        "id": secrets.token_hex(6),
        "channel": "whatsapp",
        "direction": "outbound",
        "from": TELNYX_FROM_NUMBER,
        "to": to_number,
        "subject": "",
        "body": body,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    store = load_store()
    store["messages"].append(record)
    save_store(store)
    return {"ok": True, "message": record}


# ---------------------------------------------------------------------------
# Call Control Fallback Endpoints
# ---------------------------------------------------------------------------
@app.post("/api/calls/outbound")
async def outbound_call(req: OutboundCallRequest, _auth: bool = Depends(verify_auth)):
    if not TELNYX_API_KEY or not TELNYX_CONNECTION_ID:
        raise HTTPException(status_code=400, detail="TELNYX_API_KEY or TELNYX_CONNECTION_ID missing.")
    async with httpx.AsyncClient(timeout=15) as client:
        res = await client.post(
            "https://api.telnyx.com/v2/calls",
            headers={
                "Authorization": f"Bearer {TELNYX_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "connection_id": TELNYX_CONNECTION_ID,
                "to": req.to.strip(),
                "from": TELNYX_FROM_NUMBER,
            },
        )
        if res.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Telnyx call error: {res.text}")
        data = res.json().get("data", {})
    store = load_store()
    store["calls"].append(
        {
            "direction": "outbound",
            "number": req.to.strip(),
            "call_control_id": data.get("call_control_id", ""),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    save_store(store)
    return {"ok": True, "data": data}


@app.post("/api/calls/hangup")
async def hangup_call(req: CallControlRequest, _auth: bool = Depends(verify_auth)):
    if not req.call_control_id or not TELNYX_API_KEY:
        return {"ok": True}
    async with httpx.AsyncClient(timeout=10) as client:
        await client.post(
            f"https://api.telnyx.com/v2/calls/{req.call_control_id}/actions/hangup",
            headers={"Authorization": f"Bearer {TELNYX_API_KEY}"},
            json={},
        )
    return {"ok": True}


@app.get("/api/calls")
def list_calls(_auth: bool = Depends(verify_auth)):
    store = load_store()
    return {"calls": list(reversed(store.get("calls", [])[-50:]))}


# ---------------------------------------------------------------------------
# Client Help Portal Endpoints
# ---------------------------------------------------------------------------
@app.get("/portal", response_class=HTMLResponse)
def serve_portal():
    portal_file = BASE_DIR / "portal_preview.html"
    if not portal_file.exists():
        raise HTTPException(status_code=404, detail="portal_preview.html not found.")
    return FileResponse(portal_file)


@app.get("/api/portal/state")
def get_portal_state(client_id: str = Query("default")):
    store = load_store()
    portal_map = store.setdefault("portal", {})
    state = portal_map.setdefault(
        client_id,
        {
            "access_code": "US-COMP-88291-B",
            "pending_amount": "$0.00",
            "messages": [],
        },
    )
    return state


@app.post("/api/portal/messages")
def post_portal_message(req: PortalMessageRequest):
    store = load_store()
    state = store.setdefault("portal", {}).setdefault(
        req.client_id,
        {"access_code": "US-COMP-88291-B", "pending_amount": "$0.00", "messages": []},
    )
    msg = {
        "sender": req.sender,
        "body": req.body,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    state["messages"].append(msg)
    save_store(store)
    return {"ok": True, "message": msg}


@app.post("/api/portal/amount")
def update_portal_amount(req: PortalAmountRequest, _auth: bool = Depends(verify_auth)):
    store = load_store()
    state = store.setdefault("portal", {}).setdefault(
        req.client_id,
        {"access_code": "US-COMP-88291-B", "pending_amount": "$0.00", "messages": []},
    )
    state["pending_amount"] = req.pending_amount.strip() or "$0.00"
    save_store(store)
    return {"ok": True, "pending_amount": state["pending_amount"]}


@app.post("/api/portal/code")
def update_portal_code(req: PortalCodeRequest, _auth: bool = Depends(verify_auth)):
    store = load_store()
    state = store.setdefault("portal", {}).setdefault(
        req.client_id,
        {"access_code": "US-COMP-88291-B", "pending_amount": "$0.00", "messages": []},
    )
    state["access_code"] = req.access_code.strip().upper()
    save_store(store)
    return {"ok": True, "access_code": state["access_code"]}


@app.post("/webhooks/telnyx")
async def telnyx_webhook(request: Request):
    try:
        payload = await request.json()
        event_type = payload.get("data", {}).get("event_type", "")
        event_payload = payload.get("data", {}).get("payload", {})
        if event_type == "message.received":
            store = load_store()
            msg_type = (event_payload.get("type") or "SMS").lower()
            store["messages"].append(
                {
                    "id": secrets.token_hex(6),
                    "channel": "whatsapp" if msg_type == "whatsapp" else "sms",
                    "direction": "inbound",
                    "from": event_payload.get("from", {}).get("phone_number", ""),
                    "to": TELNYX_FROM_NUMBER,
                    "subject": "",
                    "body": event_payload.get("text", ""),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            save_store(store)
    except Exception:
        pass
    return JSONResponse({"ok": True})


# ---------------------------------------------------------------------------
# Main Virtual Number UI (Self-Contained HTML)
# ---------------------------------------------------------------------------
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <title>Virtual Number &amp; Command Terminal</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
    body {
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    .naval-bg {
      background:
        radial-gradient(circle at 18% 12%, rgba(14, 165, 233, 0.22), transparent 36%),
        radial-gradient(circle at 82% 18%, rgba(30, 64, 175, 0.28), transparent 40%),
        linear-gradient(180deg, #06101f 0%, #0a192f 52%, #050c17 100%);
      background-attachment: fixed;
    }
    .glass {
      background: rgba(10, 22, 40, 0.84);
      backdrop-filter: blur(20px);
      -webkit-backdrop-filter: blur(20px);
    }
    .key-btn {
      background: rgba(15, 32, 58, 0.88);
      border: 1px solid rgba(56, 189, 248, 0.22);
      transition: all 0.12s ease;
    }
    .key-btn:hover {
      background: rgba(30, 58, 95, 0.95);
      border-color: rgba(56, 189, 248, 0.45);
    }
    .key-btn:active {
      transform: scale(0.95);
    }
  </style>
</head>
<body class="naval-bg text-slate-100 min-h-screen flex flex-col">

  <!-- PIN LOCK SCREEN -->
  <section id="lockScreen" class="flex-1 flex items-center justify-center p-4">
    <div class="w-full max-w-sm glass border border-sky-400/25 rounded-[2rem] p-6 sm:p-7 shadow-2xl space-y-5">
      <div class="text-center space-y-1.5">
        <div class="w-12 h-12 mx-auto rounded-2xl bg-sky-500/20 border border-sky-400/35 flex items-center justify-center text-sky-300 font-extrabold text-lg">
          VN
        </div>
        <h1 class="text-xl font-bold text-white">Virtual Number Terminal</h1>
        <p class="text-xs text-slate-400">Enter your access PIN to unlock</p>
      </div>

      <input
        id="pinInput"
        type="password"
        inputmode="numeric"
        maxlength="12"
        placeholder="Enter PIN"
        class="w-full text-center tracking-[0.4em] text-xl font-bold rounded-2xl bg-slate-950/80 border border-sky-400/30 px-4 py-3 text-white placeholder-slate-500 focus:outline-none focus:border-sky-400"
      />
      <p id="pinError" class="text-xs text-rose-400 text-center min-h-[16px]"></p>

      <div class="grid grid-cols-3 gap-2.5">
        <button type="button" onclick="pinTap('1')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">1</button>
        <button type="button" onclick="pinTap('2')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">2</button>
        <button type="button" onclick="pinTap('3')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">3</button>
        <button type="button" onclick="pinTap('4')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">4</button>
        <button type="button" onclick="pinTap('5')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">5</button>
        <button type="button" onclick="pinTap('6')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">6</button>
        <button type="button" onclick="pinTap('7')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">7</button>
        <button type="button" onclick="pinTap('8')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">8</button>
        <button type="button" onclick="pinTap('9')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">9</button>
        <button type="button" onclick="pinClear()" class="key-btn py-3.5 rounded-2xl text-xs font-semibold text-amber-300">CLR</button>
        <button type="button" onclick="pinTap('0')" class="key-btn py-3.5 rounded-2xl text-lg font-bold text-white">0</button>
        <button type="button" onclick="pinBackspace()" class="key-btn py-3.5 rounded-2xl text-sm font-bold text-slate-300">⌫</button>
      </div>

      <button type="button" onclick="unlockApp()" class="w-full py-3.5 rounded-2xl bg-gradient-to-r from-sky-500 to-blue-600 hover:from-sky-400 hover:to-blue-500 text-sm font-bold text-white shadow-lg transition active:scale-[0.98]">
        Unlock Terminal
      </button>
    </div>
  </section>

  <!-- MAIN APP -->
  <div id="mainApp" class="hidden flex-1 flex flex-col">
    <!-- Top Bar -->
    <header class="glass border-b border-sky-400/20 px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3 sticky top-0 z-30">
      <div class="flex items-center gap-3">
        <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-sky-500 to-blue-600 flex items-center justify-center text-white font-bold text-xs">
          VN
        </div>
        <div>
          <div id="headerNumber" class="text-sm font-bold text-white">+12024577154</div>
          <div id="webrtcStatus" class="text-[11px] text-emerald-400">Ready &bull; Naval Command Mode</div>
        </div>
      </div>

      <nav class="flex items-center gap-1.5 bg-slate-950/70 p-1 rounded-2xl border border-sky-400/20">
        <button id="tab-dialer" onclick="switchTab('dialer')" class="px-3.5 py-1.5 rounded-xl bg-sky-500 text-white text-xs font-semibold transition">Dialer</button>
        <button id="tab-messages" onclick="switchTab('messages')" class="px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">Messages</button>
        <button id="tab-settings" onclick="switchTab('settings')" class="px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">Settings</button>
        <button onclick="lockApp()" class="px-3 py-1.5 rounded-xl text-rose-300 hover:text-rose-200 text-xs font-medium transition">Lock</button>
      </nav>
    </header>

    <main class="flex-1 w-full max-w-4xl mx-auto p-4 sm:p-6 space-y-5">

      <!-- DIALER VIEW -->
      <section id="view-dialer" class="space-y-5">
        <div class="glass border border-sky-400/25 rounded-[2rem] p-5 sm:p-6 shadow-xl space-y-4">
          <input
            id="dialInput"
            type="text"
            placeholder="+12025550199"
            class="w-full text-center text-2xl font-bold tracking-wider rounded-2xl bg-slate-950/80 border border-sky-400/30 px-4 py-4 text-white placeholder-slate-500 focus:outline-none focus:border-sky-400"
          />

          <div class="grid grid-cols-3 gap-3 max-w-xs mx-auto">
            <button type="button" onclick="dialTap('1')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">1</button>
            <button type="button" onclick="dialTap('2')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">2</button>
            <button type="button" onclick="dialTap('3')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">3</button>
            <button type="button" onclick="dialTap('4')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">4</button>
            <button type="button" onclick="dialTap('5')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">5</button>
            <button type="button" onclick="dialTap('6')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">6</button>
            <button type="button" onclick="dialTap('7')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">7</button>
            <button type="button" onclick="dialTap('8')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">8</button>
            <button type="button" onclick="dialTap('9')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">9</button>
            <button type="button" onclick="dialTap('+')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">+</button>
            <button type="button" onclick="dialTap('0')" class="key-btn py-3.5 rounded-2xl text-xl font-bold">0</button>
            <button type="button" onclick="dialBackspace()" class="key-btn py-3.5 rounded-2xl text-base font-bold text-slate-300">⌫</button>
          </div>

          <div class="flex items-center justify-center gap-3 pt-2">
            <button type="button" onclick="placeCall()" class="px-8 py-3.5 rounded-2xl bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-sm font-bold text-white shadow-lg transition">
              Call
            </button>
            <button type="button" onclick="hangupCall()" class="px-6 py-3.5 rounded-2xl bg-rose-600/80 hover:bg-rose-500 text-sm font-bold text-white shadow-lg transition">
              Hang Up
            </button>
          </div>
          <p id="callStatus" class="text-xs text-center text-sky-300 min-h-[16px]"></p>
        </div>

        <div class="glass border border-sky-400/20 rounded-2xl p-5 space-y-3">
          <div class="flex items-center justify-between">
            <h3 class="text-sm font-bold text-white">Recent Calls</h3>
            <button type="button" onclick="loadCalls()" class="text-xs text-sky-300 hover:underline">Refresh</button>
          </div>
          <div id="recentCallsList" class="text-xs text-slate-400 space-y-2">No calls yet.</div>
        </div>
      </section>

      <!-- MESSAGES VIEW -->
      <section id="view-messages" class="hidden space-y-5">
        <!-- Contacts Bar -->
        <div class="glass border border-sky-400/25 rounded-2xl p-4 space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h3 class="text-sm font-bold text-white">Contacts</h3>
            <div class="flex flex-wrap gap-2">
              <input id="contactName" type="text" placeholder="Name" class="rounded-xl bg-slate-950/80 border border-sky-400/25 px-3 py-1.5 text-sm text-white placeholder-slate-400 focus:outline-none focus:border-sky-400" />
              <input id="contactNumber" type="text" placeholder="+1..." class="rounded-xl bg-slate-950/80 border border-sky-400/25 px-3 py-1.5 text-sm text-white placeholder-slate-400 focus:outline-none focus:border-sky-400" />
        <!-- Send SMS / WhatsApp Panel -->
        <div class="glass border border-sky-400/25 rounded-2xl p-5 space-y-3.5">
          <div class="flex items-center justify-between gap-2">
            <h3 id="msgPanelTitle" class="text-base font-bold text-white">Send SMS</h3>
            <div class="flex items-center gap-1 bg-slate-950/70 p-1 rounded-xl border border-sky-400/20">
              <button type="button" id="ch-sms" onclick="setMsgChannel('sms')" class="px-3 py-1 rounded-lg bg-sky-500 text-white text-xs font-bold transition">SMS</button>
              <button type="button" id="ch-whatsapp" onclick="setMsgChannel('whatsapp')" class="px-3 py-1 rounded-lg text-slate-300 hover:text-white text-xs font-semibold transition">WhatsApp</button>
            </div>
          </div>
          <input id="smsTo" type="text" placeholder="+12092040633" class="w-full rounded-xl bg-slate-950/85 border border-sky-400/30 px-4 py-3 text-base text-white placeholder-slate-400 focus:outline-none focus:border-sky-400" />
          <input id="smsSubject" type="text" placeholder="Subject (optional)" class="w-full rounded-xl bg-slate-950/85 border border-sky-400/30 px-4 py-3 text-base text-white placeholder-slate-400 focus:outline-none focus:border-sky-400" />
          <textarea
            id="smsBody"
            rows="6"
            oninput="updateSmsCounter()"
            placeholder="Write your SMS message here..."
            class="w-full rounded-xl bg-slate-950/85 border border-sky-400/30 px-4 py-3 text-base leading-relaxed text-white placeholder-slate-400 focus:outline-none focus:border-sky-400 resize-y"
          ></textarea>
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span id="smsCounter" class="text-xs text-slate-300">0 chars &bull; 0/10 SMS parts</span>
            <button type="button" id="sendMsgBtn" onclick="sendSms()" class="px-6 py-2.5 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 hover:from-sky-400 hover:to-blue-500 text-sm font-bold text-white shadow-lg transition">
              Send SMS
            </button>
          </div>
          <p id="smsStatus" class="text-xs min-h-[16px]"></p>
        </div>

        <!-- Message History -->
        <div class="glass border border-sky-400/20 rounded-2xl p-5 space-y-3">
          <div class="flex items-center justify-between">
            <h3 class="text-base font-bold text-white">Message History</h3>
            <button type="button" onclick="loadMessages()" class="text-xs text-sky-300 hover:underline">Refresh</button>
          </div>
          <div id="messagesList" class="space-y-2.5 text-sm text-slate-300">No messages yet.</div>
        </div>
      </section>

      <!-- SETTINGS VIEW -->
      <section id="view-settings" class="hidden space-y-5">
        <div class="glass border border-sky-400/25 rounded-2xl p-5 space-y-4">
          <h3 class="text-base font-bold text-white">Voice FX Presets</h3>
          <p class="text-xs text-slate-400">Select your active tactical voice profile for calls.</p>
          <div class="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <button type="button" onclick="selectVoiceFx('Normal')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-white">Normal</button>
            <button type="button" onclick="selectVoiceFx('Military Radio')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-amber-300">Military Radio</button>
            <button type="button" onclick="selectVoiceFx('Deep Command')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-sky-300">Deep Command</button>
            <button type="button" onclick="selectVoiceFx('Military Voice')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-emerald-300">Military Voice</button>
            <button type="button" onclick="selectVoiceFx('Deep')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-slate-200">Deep</button>
            <button type="button" onclick="selectVoiceFx('Warm')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-slate-200">Warm</button>
            <button type="button" onclick="selectVoiceFx('Bright')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-slate-200">Bright</button>
            <button type="button" onclick="selectVoiceFx('Synth')" class="key-btn py-2.5 px-3 rounded-xl text-xs font-semibold text-slate-200">Synth</button>
          </div>
          <p id="voiceFxStatus" class="text-xs text-sky-300">Active preset: Normal</p>
        </div>

        <div class="glass border border-sky-400/25 rounded-2xl p-5 space-y-3">
          <h3 class="text-base font-bold text-white">Change Unlock PIN</h3>
          <div class="flex gap-2 max-w-sm">
            <input id="newPinInput" type="password" inputmode="numeric" placeholder="New PIN (4+ digits)" class="flex-1 rounded-xl bg-slate-950/80 border border-sky-400/30 px-3 py-2 text-sm text-white" />
            <button type="button" onclick="changePin()" class="px-4 py-2 rounded-xl bg-sky-500 hover:bg-sky-400 text-xs font-bold text-white">Save</button>
          </div>
          <p id="pinChangeStatus" class="text-xs min-h-[16px]"></p>
        </div>
      </section>

    </main>
  </div>

  <script>
    let authToken = sessionStorage.getItem("vn_token") || "";
    let currentCallControlId = "";
    let activeMsgChannel = "sms";

    function escapeHtml(s) {
      return String(s || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function authHeaders() {
      return {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + authToken,
      };
    }

    function pinTap(digit) {
      const inp = document.getElementById("pinInput");
      if (inp) inp.value += String(digit);
      const err = document.getElementById("pinError");
      if (err) err.textContent = "";
    }

    function pinClear() {
      const inp = document.getElementById("pinInput");
      if (inp) inp.value = "";
      const err = document.getElementById("pinError");
      if (err) err.textContent = "";
    }

    function pinBackspace() {
      const inp = document.getElementById("pinInput");
      if (inp) inp.value = inp.value.slice(0, -1);
    }

    async function unlockApp() {
      const inp = document.getElementById("pinInput");
      const err = document.getElementById("pinError");
      const pin = (inp ? inp.value : "").trim();
      if (!pin) {
        if (err) err.textContent = "Please enter your PIN.";
        return;
      }
      if (err) err.textContent = "Verifying...";
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin }),
        });
        const data = await res.json();
        if (!res.ok || !data.token) {
          if (err) err.textContent = data.detail || "Invalid PIN. Please try again.";
          return;
        }
        authToken = data.token;
        sessionStorage.setItem("vn_token", authToken);
        if (data.from_number) {
          const hn = document.getElementById("headerNumber");
          if (hn) hn.textContent = data.from_number;
        }
        if (err) err.textContent = "";
        initAfterUnlock();
      } catch (e) {
        if (err) err.textContent = "Network error while unlocking. Please try again.";
      }
    }

    function initAfterUnlock() {
      document.getElementById("lockScreen").classList.add("hidden");
      document.getElementById("mainApp").classList.remove("hidden");
      loadCalls();
      loadContacts();
      loadMessages();
      updateSmsCounter();
    }

    function setMsgChannel(ch) {
      activeMsgChannel = ch === "whatsapp" ? "whatsapp" : "sms";
      const isWa = activeMsgChannel === "whatsapp";
      document.getElementById("ch-sms").className = !isWa
        ? "px-3 py-1 rounded-lg bg-sky-500 text-white text-xs font-bold transition"
        : "px-3 py-1 rounded-lg text-slate-300 hover:text-white text-xs font-semibold transition";
      document.getElementById("ch-whatsapp").className = isWa
        ? "px-3 py-1 rounded-lg bg-emerald-600 text-white text-xs font-bold transition"
        : "px-3 py-1 rounded-lg text-slate-300 hover:text-white text-xs font-semibold transition";
      document.getElementById("msgPanelTitle").textContent = isWa ? "Send WhatsApp (Telnyx API)" : "Send SMS";
      document.getElementById("sendMsgBtn").textContent = isWa ? "Send WhatsApp" : "Send SMS";
      document.getElementById("smsSubject").classList.toggle("hidden", isWa);
      document.getElementById("smsBody").placeholder = isWa
        ? "Write your WhatsApp Business message here..."
        : "Write your SMS message here...";
      updateSmsCounter();
    }

    function lockApp() {
      authToken = "";
      sessionStorage.removeItem("vn_token");
      document.getElementById("mainApp").classList.add("hidden");
      document.getElementById("lockScreen").classList.remove("hidden");
      pinClear();
    }

    function switchTab(tab) {
      ["dialer", "messages", "settings"].forEach((name) => {
        const view = document.getElementById("view-" + name);
        const btn = document.getElementById("tab-" + name);
        if (view) view.classList.toggle("hidden", name !== tab);
        if (btn) {
          btn.className = name === tab
            ? "px-3.5 py-1.5 rounded-xl bg-sky-500 text-white text-xs font-semibold transition"
            : "px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition";
        }
      });
    }

    // Dialer Helpers
    function dialTap(ch) {
      const inp = document.getElementById("dialInput");
      if (inp) inp.value += String(ch);
    }

    function dialBackspace() {
      const inp = document.getElementById("dialInput");
      if (inp) inp.value = inp.value.slice(0, -1);
    }

    async function placeCall() {
      const to = document.getElementById("dialInput").value.trim();
      const status = document.getElementById("callStatus");
      if (!to) {
        status.textContent = "Enter a number to call.";
        return;
      }
      status.textContent = "Calling " + to + "...";
      try {
        const res = await fetch("/api/calls/outbound", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ to }),
        });
        const data = await res.json();
        if (!res.ok) {
          status.textContent = data.detail || "Call failed.";
          return;
        }
        currentCallControlId = (data.data && data.data.call_control_id) || "";
        status.textContent = "Call placed to " + to;
        loadCalls();
      } catch (e) {
        status.textContent = "Error placing call.";
      }
    }

    async function hangupCall() {
      const status = document.getElementById("callStatus");
      try {
        await fetch("/api/calls/hangup", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ call_control_id: currentCallControlId }),
        });
      } catch (e) {}
      currentCallControlId = "";
      status.textContent = "Call ended.";
    }

    async function loadCalls() {
      const box = document.getElementById("recentCallsList");
      if (!authToken || !box) return;
      try {
        const res = await fetch("/api/calls", { headers: authHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        const calls = data.calls || [];
        if (!calls.length) {
          box.textContent = "No calls yet.";
          return;
        }
        box.innerHTML = calls.map((c) =>
          `<div class="flex items-center justify-between px-3 py-2 rounded-xl bg-slate-950/60 border border-white/10">
            <span class="font-semibold text-white">${escapeHtml(c.number)}</span>
            <span class="text-[11px] text-slate-400">${escapeHtml(c.direction)} &bull; ${(c.created_at || "").slice(0, 16).replace("T", " ")}</span>
          </div>`
        ).join("");
      } catch (e) {}
    }

    // Contacts Helpers
    async function loadContacts() {
      const box = document.getElementById("contactsList");
      if (!authToken || !box) return;
      try {
        const res = await fetch("/api/contacts", { headers: authHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        const contacts = data.contacts || [];
        if (!contacts.length) {
          box.textContent = "No saved contacts yet.";
          return;
        }
        box.innerHTML = contacts.map((c) =>
          `<div class="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-950/80 border border-sky-400/30">
            <button type="button" onclick="selectContact('${escapeHtml(c.number)}')" class="text-sky-200 hover:text-white font-semibold">${escapeHtml(c.name)} (${escapeHtml(c.number)})</button>
            <button type="button" onclick="removeContact('${escapeHtml(c.id)}')" class="text-rose-400 hover:text-rose-300 font-bold">×</button>
          </div>`
        ).join("");
      } catch (e) {}
    }

    function selectContact(number) {
      const smsTo = document.getElementById("smsTo");
      const dialInput = document.getElementById("dialInput");
      if (smsTo) smsTo.value = number;
      if (dialInput) dialInput.value = number;
    }

    async function saveContact() {
      const name = document.getElementById("contactName").value.trim();
      const number = document.getElementById("contactNumber").value.trim();
      if (!name || !number) return;
      const res = await fetch("/api/contacts", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ name, number }),
      });
      if (res.ok) {
        document.getElementById("contactName").value = "";
        document.getElementById("contactNumber").value = "";
        loadContacts();
      }
    }

    async function removeContact(id) {
      await fetch("/api/contacts/" + encodeURIComponent(id), {
        method: "DELETE",
        headers: authHeaders(),
      });
      loadContacts();
    }

    // SMS Helpers
    function updateSmsCounter() {
      const body = (document.getElementById("smsBody").value || "");
      const subject = (document.getElementById("smsSubject").value || "").trim();
      const full = subject ? `[${subject}]\n${body}` : body;
      const isUnicode = /[^\x00-\x7F]/.test(full);
      const perPart = isUnicode ? 67 : 153;
      const parts = full.length === 0 ? 0 : Math.ceil(full.length / perPart);
      const el = document.getElementById("smsCounter");
      if (el) {
        el.textContent = `${full.length} chars • ${parts}/10 SMS parts${isUnicode ? " (Unicode)" : ""}`;
        el.className = parts > 10 ? "text-xs font-bold text-rose-400" : "text-xs text-slate-300";
      }
    }

    async function sendSms() {
      const to = document.getElementById("smsTo").value.trim();
      const subject = document.getElementById("smsSubject").value.trim();
      const body = document.getElementById("smsBody").value.trim();
      const status = document.getElementById("smsStatus");
      const isWa = activeMsgChannel === "whatsapp";
      if (!to || !body) {
        status.className = "text-xs text-rose-400";
        status.textContent = "Please enter both destination number and message body.";
        return;
      }
      status.className = "text-xs text-sky-300";
      status.textContent = isWa ? "Sending WhatsApp..." : "Sending SMS...";
      try {
        const res = await fetch(isWa ? "/api/whatsapp/send" : "/api/messages/send", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(isWa ? { to, body } : { to, subject, body }),
        });
        const data = await res.json();
        if (!res.ok) {
          status.className = "text-xs text-rose-400";
          status.textContent = data.detail || (isWa ? "Failed to send WhatsApp." : "Failed to send SMS.");
          return;
        }
        status.className = "text-xs text-emerald-400";
        status.textContent = isWa ? "WhatsApp sent successfully!" : "SMS sent successfully!";
        document.getElementById("smsBody").value = "";
        updateSmsCounter();
        loadMessages();
      } catch (e) {
        status.className = "text-xs text-rose-400";
        status.textContent = "Network error sending message.";
      }
    }

    async function loadMessages() {
      const box = document.getElementById("messagesList");
      if (!authToken || !box) return;
      try {
        const res = await fetch("/api/messages", { headers: authHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        const msgs = data.messages || [];
        if (!msgs.length) {
          box.textContent = "No messages yet.";
          return;
        }
        box.innerHTML = msgs.map((m) =>
          `<div class="p-3.5 rounded-xl bg-slate-950/75 border border-white/10 space-y-1">
            <div class="flex items-center justify-between text-xs">
              <span class="font-bold ${m.direction === "outbound" ? "text-sky-300" : "text-emerald-300"}">${m.channel === "whatsapp" ? "[WHATSAPP] " : "[SMS] "}${escapeHtml(m.direction.toUpperCase())} &bull; ${escapeHtml(m.direction === "outbound" ? m.to : m.from)}</span>
              <span class="text-slate-400">${(m.created_at || "").slice(0, 16).replace("T", " ")}</span>
            </div>
            ${m.subject ? `<div class="text-xs font-bold text-amber-300">Subject: ${escapeHtml(m.subject)}</div>` : ""}
            <div class="text-sm text-slate-100 whitespace-pre-wrap">${escapeHtml(m.body)}</div>
          </div>`
        ).join("");
      } catch (e) {}
    }

    // Settings Helpers
    function selectVoiceFx(name) {
      document.getElementById("voiceFxStatus").textContent = "Active preset: " + name;
    }

    async function changePin() {
      const newPin = document.getElementById("newPinInput").value.trim();
      const status = document.getElementById("pinChangeStatus");
      if (newPin.length < 4) {
        status.className = "text-xs text-rose-400";
        status.textContent = "PIN must be at least 4 digits.";
        return;
      }
      const res = await fetch("/api/auth/pin", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ new_pin: newPin }),
      });
      const data = await res.json();
      if (res.ok) {
        status.className = "text-xs text-emerald-400";
        status.textContent = "PIN updated successfully.";
        document.getElementById("newPinInput").value = "";
      } else {
        status.className = "text-xs text-rose-400";
        status.textContent = data.detail || "Could not update PIN.";
      }
    }

    // Enter key support on PIN input
    document.getElementById("pinInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") unlockApp();
    });
    document.getElementById("smsSubject").addEventListener("input", updateSmsCounter);

    if (authToken) {
      initAfterUnlock();
    }
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(content=HTML_PAGE)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)