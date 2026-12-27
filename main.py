import os
import json
import secrets
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request, Depends, Header
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Configuration & Environment
# ---------------------------------------------------------------------------
TELNYX_API_KEY = os.getenv("TELNYX_API_KEY", "").strip()
TELNYX_FROM_NUMBER = os.getenv("TELNYX_FROM_NUMBER", "+12024577154").strip()
TELNYX_CONNECTION_ID = os.getenv("TELNYX_CONNECTION_ID", "").strip()
TELNYX_CREDENTIAL_CONNECTION_ID = os.getenv("TELNYX_CREDENTIAL_CONNECTION_ID", "").strip()
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "https://sole-client-i2ny.onrender.com").strip().rstrip("/")
DEFAULT_PIN = os.getenv("APP_PIN", "1524").strip() or "1524"

DATA_DIR = Path("data")
DATA_DIR.mkdir(exist_ok=True, parents=True)
STATE_FILE = DATA_DIR / "state.json"

# In-memory active session tokens
ACTIVE_TOKENS = set()


def _default_state() -> Dict[str, Any]:
    return {
        "settings": {
            "pin": DEFAULT_PIN,
            "forward_to": "",
            "dnd": False,
            "auto_reply": "",
        },
        "messages": [],
        "calls": [],
        "portal": {
            "access_code": "HELP2027",
            "pending_amount": "$0.00",
            "messages": [
                {
                    "sender": "agent",
                    "body": "Hello customer, please present your customer ID code so we can assist you.",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            ],
        },
    }


def load_state() -> Dict[str, Any]:
    if not STATE_FILE.exists():
        st = _default_state()
        save_state(st)
        return st
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return _default_state()
        base = _default_state()
        for k, v in base.items():
            if k not in data:
                data[k] = v
        return data
    except Exception:
        return _default_state()


def save_state(state: Dict[str, Any]) -> None:
    try:
        STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception as e:
        print(f"Warning: failed to save state: {e}")


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------
app = FastAPI(title="Virtual Number & Portal")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def verify_auth(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
    token = authorization.split(" ", 1)[1].strip()
    if token not in ACTIVE_TOKENS:
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
    return token


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    pin: str


class SettingsRequest(BaseModel):
    forward_to: Optional[str] = ""
    dnd: Optional[bool] = False
    auto_reply: Optional[str] = ""
    new_pin: Optional[str] = ""


class SmsSendRequest(BaseModel):
    to: str
    body: str


class CallOutboundRequest(BaseModel):
    to: str


class CallActionRequest(BaseModel):
    call_control_id: Optional[str] = None


class PortalMessageRequest(BaseModel):
    client_id: str = "default"
    sender: str = "client"
    body: str


class PortalAmountRequest(BaseModel):
    amount: str


class PortalCodeRequest(BaseModel):
    access_code: str


# ---------------------------------------------------------------------------
# Health & Auth Endpoints
# ---------------------------------------------------------------------------
@app.get("/health")
async def health():
    return {
        "status": "ok",
        "number": TELNYX_FROM_NUMBER,
        "telnyx_configured": bool(TELNYX_API_KEY),
        "webrtc_configured": bool(TELNYX_API_KEY and TELNYX_CREDENTIAL_CONNECTION_ID),
        "time": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/auth/login")
async def login(req: LoginRequest):
    state = load_state()
    current_pin = str(state.get("settings", {}).get("pin", DEFAULT_PIN))
    if req.pin.strip() != current_pin:
        raise HTTPException(status_code=401, detail="Incorrect PIN")
    token = secrets.token_urlsafe(32)
    ACTIVE_TOKENS.add(token)
    return {"token": token}


@app.post("/api/auth/logout")
async def logout(authorization: Optional[str] = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        ACTIVE_TOKENS.discard(token)
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Settings Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/settings")
async def get_settings(_: str = Depends(verify_auth)):
    state = load_state()
    s = state.get("settings", {})
    return {
        "forward_to": s.get("forward_to", ""),
        "dnd": bool(s.get("dnd", False)),
        "auto_reply": s.get("auto_reply", ""),
        "from_number": TELNYX_FROM_NUMBER,
    }


@app.post("/api/settings")
async def update_settings(req: SettingsRequest, _: str = Depends(verify_auth)):
    state = load_state()
    s = state.setdefault("settings", {})
    s["forward_to"] = (req.forward_to or "").strip()
    s["dnd"] = bool(req.dnd)
    s["auto_reply"] = (req.auto_reply or "").strip()
    if req.new_pin and req.new_pin.strip():
        s["pin"] = req.new_pin.strip()
    save_state(state)
    return {"status": "saved", "settings": {"forward_to": s["forward_to"], "dnd": s["dnd"], "auto_reply": s["auto_reply"]}}


# ---------------------------------------------------------------------------
# Messages (SMS) Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/messages")
async def list_messages(_: str = Depends(verify_auth)):
    state = load_state()
    return {"messages": state.get("messages", [])[-500:]}


@app.post("/api/messages/send")
async def send_sms(req: SmsSendRequest, _: str = Depends(verify_auth)):
    to_num = req.to.strip()
    body = req.body.strip()
    if not to_num or not body:
        raise HTTPException(status_code=400, detail="Recipient and message body are required.")

    telnyx_status = "queued"
    if TELNYX_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "https://api.telnyx.com/v2/messages",
                    headers={
                        "Authorization": f"Bearer {TELNYX_API_KEY}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "from": TELNYX_FROM_NUMBER,
                        "to": to_num,
                        "text": body,
                    },
                )
                if resp.status_code >= 400:
                    raise HTTPException(status_code=resp.status_code, detail=f"Telnyx error: {resp.text}")
                telnyx_status = "sent"
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to send SMS: {e}")

    state = load_state()
    msg = {
        "id": secrets.token_hex(8),
        "direction": "outbound",
        "from": TELNYX_FROM_NUMBER,
        "to": to_num,
        "body": body,
        "status": telnyx_status,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    state.setdefault("messages", []).append(msg)
    save_state(state)
    return {"status": telnyx_status, "message": msg}


# ---------------------------------------------------------------------------
# WebRTC Token & Calls Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/telnyx/webrtc-token")
async def get_webrtc_token(_: str = Depends(verify_auth)):
    if not TELNYX_API_KEY or not TELNYX_CREDENTIAL_CONNECTION_ID:
        raise HTTPException(status_code=400, detail="TELNYX_CREDENTIAL_CONNECTION_ID is not set in Render.")
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"https://api.telnyx.com/v2/telephony_credentials/{TELNYX_CREDENTIAL_CONNECTION_ID}/token",
                headers={
                    "Authorization": f"Bearer {TELNYX_API_KEY}",
                    "Content-Type": "application/json",
                },
            )
            if resp.status_code >= 400:
                raise HTTPException(status_code=resp.status_code, detail=f"Telnyx token error: {resp.text}")
            return {"token": resp.text.strip()}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/calls")
async def list_calls(_: str = Depends(verify_auth)):
    state = load_state()
    return {"calls": state.get("calls", [])[-100:]}


@app.delete("/api/calls")
async def clear_calls(_: str = Depends(verify_auth)):
    state = load_state()
    state["calls"] = []
    save_state(state)
    return {"status": "cleared"}


@app.post("/api/calls/outbound")
async def place_outbound_call(req: CallOutboundRequest, _: str = Depends(verify_auth)):
    to_num = req.to.strip()
    if not to_num:
        raise HTTPException(status_code=400, detail="Destination number required.")

    call_control_id = f"call_{secrets.token_hex(6)}"
    if TELNYX_API_KEY and TELNYX_CONNECTION_ID:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "https://api.telnyx.com/v2/calls",
                    headers={
                        "Authorization": f"Bearer {TELNYX_API_KEY}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "connection_id": TELNYX_CONNECTION_ID,
                        "to": to_num,
                        "from": TELNYX_FROM_NUMBER,
                        "webhook_url": f"{PUBLIC_BASE_URL}/webhooks/telnyx",
                    },
                )
                if resp.status_code >= 400:
                    raise HTTPException(status_code=resp.status_code, detail=f"Telnyx call error: {resp.text}")
                data = resp.json().get("data", {})
                call_control_id = data.get("call_control_id", call_control_id)
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    state = load_state()
    entry = {
        "call_control_id": call_control_id,
        "direction": "outbound",
        "from": TELNYX_FROM_NUMBER,
        "to": to_num,
        "status": "ringing",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    state.setdefault("calls", []).append(entry)
    save_state(state)
    return {"status": "ringing", "call": entry}


@app.post("/api/calls/answer")
async def answer_call(req: CallActionRequest, _: str = Depends(verify_auth)):
    ccid = req.call_control_id
    state = load_state()
    if ccid:
        for c in state.get("calls", []):
            if c.get("call_control_id") == ccid:
                c["status"] = "answered"
                break
        save_state(state)
        if TELNYX_API_KEY:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    await client.post(
                        f"https://api.telnyx.com/v2/calls/{ccid}/actions/answer",
                        headers={
                            "Authorization": f"Bearer {TELNYX_API_KEY}",
                            "Content-Type": "application/json",
                        },
                        json={},
                    )
            except Exception as e:
                print(f"Answer webhook call error: {e}")
    return {"status": "answered", "call_control_id": ccid}


@app.post("/api/calls/hangup")
async def hangup_call(req: CallActionRequest, _: str = Depends(verify_auth)):
    ccid = req.call_control_id
    state = load_state()
    if ccid:
        for c in state.get("calls", []):
            if c.get("call_control_id") == ccid:
                c["status"] = "completed"
                break
        save_state(state)
        if TELNYX_API_KEY:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    await client.post(
                        f"https://api.telnyx.com/v2/calls/{ccid}/actions/hangup",
                        headers={
                            "Authorization": f"Bearer {TELNYX_API_KEY}",
                            "Content-Type": "application/json",
                        },
                        json={},
                    )
            except Exception as e:
                print(f"Hangup webhook call error: {e}")
    return {"status": "completed", "call_control_id": ccid}


# ---------------------------------------------------------------------------
# Telnyx Webhook Receiver (Voice & SMS)
# ---------------------------------------------------------------------------
@app.post("/webhooks/telnyx")
async def telnyx_webhook(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return {"ok": True}

    data = payload.get("data", {})
    event_type = data.get("event_type", "")
    event_payload = data.get("payload", {})
    state = load_state()

    if event_type == "message.received":
        from_num = (event_payload.get("from", {}) or {}).get("phone_number", "")
        to_list = event_payload.get("to", []) or []
        to_num = to_list[0].get("phone_number", TELNYX_FROM_NUMBER) if to_list else TELNYX_FROM_NUMBER
        text = event_payload.get("text", "")
        if from_num and text:
            state.setdefault("messages", []).append({
                "id": event_payload.get("id", secrets.token_hex(8)),
                "direction": "inbound",
                "from": from_num,
                "to": to_num,
                "body": text,
                "status": "received",
                "created_at": datetime.now(timezone.utc).isoformat(),
            })
            save_state(state)

    elif event_type == "call.initiated":
        ccid = event_payload.get("call_control_id", "")
        direction = event_payload.get("direction", "incoming")
        from_num = event_payload.get("from", "")
        to_num = event_payload.get("to", TELNYX_FROM_NUMBER)
        if ccid:
            existing = next((c for c in state.get("calls", []) if c.get("call_control_id") == ccid), None)
            if not existing:
                state.setdefault("calls", []).append({
                    "call_control_id": ccid,
                    "direction": "inbound" if direction == "incoming" else "outbound",
                    "from": from_num,
                    "to": to_num,
                    "status": "ringing",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                })
                save_state(state)

    elif event_type == "call.answered":
        ccid = event_payload.get("call_control_id", "")
        for c in state.get("calls", []):
            if c.get("call_control_id") == ccid:
                c["status"] = "answered"
                break
        save_state(state)

    elif event_type == "call.hangup":
        ccid = event_payload.get("call_control_id", "")
        for c in state.get("calls", []):
            if c.get("call_control_id") == ccid:
                c["status"] = "completed"
                break
        save_state(state)

    return {"ok": True}


# ---------------------------------------------------------------------------
# Client Portal Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/portal/state")
async def get_portal_state():
    state = load_state()
    return state.get("portal", {})


@app.post("/api/portal/messages")
async def post_portal_message(req: PortalMessageRequest):
    state = load_state()
    portal = state.setdefault("portal", {"access_code": "HELP2027", "pending_amount": "$0.00", "messages": []})
    msg = {
        "sender": req.sender,
        "body": req.body,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    portal.setdefault("messages", []).append(msg)
    save_state(state)
    return {"status": "ok", "message": msg}


@app.post("/api/portal/amount")
async def update_portal_amount(req: PortalAmountRequest, _: str = Depends(verify_auth)):
    state = load_state()
    state.setdefault("portal", {})["pending_amount"] = req.amount.strip()
    save_state(state)
    return {"status": "ok", "pending_amount": req.amount.strip()}


@app.post("/api/portal/code")
async def update_portal_code(req: PortalCodeRequest, _: str = Depends(verify_auth)):
    state = load_state()
    state.setdefault("portal", {})["access_code"] = req.access_code.strip().upper()
    save_state(state)
    return {"status": "ok", "access_code": req.access_code.strip().upper()}


@app.get("/portal", response_class=HTMLResponse)
async def serve_portal():
    portal_path = Path("portal_preview.html")
    if portal_path.exists():
        return portal_path.read_text(encoding="utf-8")
    return "<h1>portal_preview.html not found</h1>"


# ---------------------------------------------------------------------------
# Mount Aura AI Sub-App if present
# ---------------------------------------------------------------------------
try:
    from aura_server import app as aura_app
    app.mount("/aura", aura_app)
except Exception as e:
    print(f"Info: aura_server not mounted ({e})")


# ---------------------------------------------------------------------------
# Frontend Virtual Number App
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def serve_app():
    html = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <title>Virtual Number &amp; Portal</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://unpkg.com/@telnyx/webrtc@2.22.0/lib/bundle.js"></script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
    body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; }
    .ambient-bg {
      background:
        radial-gradient(circle at 12% 10%, rgba(56, 189, 248, 0.16), transparent 36%),
        radial-gradient(circle at 88% 12%, rgba(59, 130, 246, 0.14), transparent 34%),
        radial-gradient(circle at 50% 95%, rgba(99, 102, 241, 0.16), transparent 44%),
        #050a18;
    }
    .glass {
      background: rgba(15, 23, 42, 0.80);
      backdrop-filter: blur(22px);
      -webkit-backdrop-filter: blur(22px);
    }
  </style>
</head>
<body class="ambient-bg text-slate-100 h-[100dvh] w-full max-w-full flex flex-col overflow-hidden">

  <!-- PIN Lock Screen with Interactive Lock Pad -->
  <div id="lockScreen" class="fixed inset-0 z-50 ambient-bg flex items-center justify-center p-4">
    <div class="w-full max-w-xs glass border border-blue-400/25 rounded-[2rem] p-6 shadow-2xl shadow-blue-950/70 space-y-5 text-center">
      <div class="space-y-1">
        <div class="w-12 h-12 mx-auto rounded-2xl bg-sky-500/20 border border-sky-400/30 flex items-center justify-center text-sky-300 font-bold text-lg">
          VN
        </div>
        <h2 class="text-lg font-bold text-white">Virtual Number</h2>
        <p class="text-xs text-slate-400">Enter your 4-digit PIN</p>
      </div>

      <form onsubmit="unlockApp(event)" class="space-y-4">
        <input id="pinInput" type="password" inputmode="numeric" maxlength="6" placeholder="••••"
          class="w-full text-center tracking-[0.5em] text-2xl font-bold rounded-2xl bg-slate-950/80 border border-blue-400/25 py-3 text-white focus:outline-none focus:border-sky-400" />
        <p id="pinError" class="text-xs text-rose-400 hidden">Incorrect PIN</p>

        <!-- On-Screen Interactive Lock Pad -->
        <div class="grid grid-cols-3 gap-2.5 pt-1">
          <button type="button" onclick="pinPress('1')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">1</button>
          <button type="button" onclick="pinPress('2')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">2</button>
          <button type="button" onclick="pinPress('3')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">3</button>
          <button type="button" onclick="pinPress('4')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">4</button>
          <button type="button" onclick="pinPress('5')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">5</button>
          <button type="button" onclick="pinPress('6')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">6</button>
          <button type="button" onclick="pinPress('7')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">7</button>
          <button type="button" onclick="pinPress('8')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">8</button>
          <button type="button" onclick="pinPress('9')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">9</button>
          <button type="button" onclick="pinClear()" class="h-12 rounded-2xl bg-slate-900/90 hover:bg-slate-800 text-slate-300 text-xs font-semibold active:scale-95 transition">Clear</button>
          <button type="button" onclick="pinPress('0')" class="h-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-white text-lg font-semibold active:scale-95 transition">0</button>
          <button type="button" onclick="pinBackspace()" class="h-12 rounded-2xl bg-slate-900/90 hover:bg-slate-800 text-slate-300 text-sm font-semibold active:scale-95 transition">⌫</button>
        </div>

        <button type="submit" class="w-full py-3 rounded-2xl bg-gradient-to-r from-sky-500 to-blue-600 hover:from-sky-400 hover:to-blue-500 text-sm font-semibold text-white shadow-lg transition active:scale-[0.98]">
          Unlock
        </button>
      </form>
    </div>
  </div>

  <!-- Header -->
  <header class="border-b border-white/10 glass px-4 sm:px-6 py-2.5 flex items-center justify-between gap-2 shrink-0 z-20">
    <div class="flex items-center gap-2.5 min-w-0">
      <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-sky-500 to-blue-600 flex items-center justify-center font-bold text-white text-xs shrink-0">VN</div>
      <div class="min-w-0">
        <div class="text-sm font-bold text-white truncate">+1 (202) 457-7154</div>
        <div id="webrtcStatus" class="text-[10px] text-amber-300 truncate">WebRTC connecting...</div>
      </div>
    </div>
    <div class="flex items-center gap-2">
      <button onclick="toggleNotifPanel()" class="relative px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-xs font-semibold text-slate-200 transition">
        Alerts <span id="notifBadge" class="hidden ml-1 px-1.5 py-0.5 rounded-full bg-rose-500 text-white text-[10px]">0</span>
      </button>
      <a href="/portal?mode=agent" class="px-3 py-1.5 rounded-xl bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/25 text-xs font-semibold text-sky-200 transition">Portal</a>
      <button onclick="lockApp()" class="px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-xs font-semibold text-slate-300 transition">Lock</button>
    </div>
  </header>

  <!-- Notifications Dropdown -->
  <div id="notifPanel" class="hidden fixed right-3 top-16 w-[calc(100vw-24px)] max-w-sm glass border border-blue-400/30 rounded-3xl shadow-2xl shadow-blue-950/70 z-40 overflow-hidden">
    <div class="px-4 py-3 border-b border-white/10 flex items-center justify-between">
      <span class="text-xs font-bold text-white">Notifications</span>
      <button onclick="clearNotifs()" class="text-[11px] text-sky-300 hover:underline">Clear all</button>
    </div>
    <div id="notifList" class="max-h-72 overflow-y-auto p-3 space-y-2 text-xs text-slate-300">
      <div class="text-center text-slate-400 py-4">No notifications yet.</div>
    </div>
  </div>

  <!-- Main Content -->
  <main class="flex-1 min-h-0 w-full max-w-4xl mx-auto p-3 sm:p-5 flex flex-col gap-3 overflow-hidden">
    <!-- Tabs -->
    <div class="flex gap-1.5 bg-slate-950/70 p-1 rounded-2xl border border-white/10 shrink-0">
      <button id="tabBtn-dialer" onclick="switchTab('dialer')" class="flex-1 py-2 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 text-white text-xs font-semibold transition">Dialer</button>
      <button id="tabBtn-messages" onclick="switchTab('messages')" class="flex-1 py-2 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">Messages</button>
      <button id="tabBtn-calls" onclick="switchTab('calls')" class="flex-1 py-2 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">Call Logs</button>
      <button id="tabBtn-settings" onclick="switchTab('settings')" class="flex-1 py-2 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">Settings</button>
    </div>

    <!-- TAB: DIALER -->
    <section id="tab-dialer" class="flex-1 glass border border-blue-400/20 rounded-[2rem] p-5 flex flex-col items-center justify-center gap-4 overflow-y-auto">
      <input id="dialInput" type="text" placeholder="+1 (___) ___-____"
        class="w-full max-w-xs text-center text-2xl font-bold tracking-wider rounded-2xl bg-slate-950/80 border border-blue-400/25 px-4 py-3 text-white focus:outline-none focus:border-sky-400" />
      <div class="grid grid-cols-3 gap-3 w-full max-w-xs">
        <button onclick="dialPress('1')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">1</button>
        <button onclick="dialPress('2')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">2</button>
        <button onclick="dialPress('3')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">3</button>
        <button onclick="dialPress('4')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">4</button>
        <button onclick="dialPress('5')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">5</button>
        <button onclick="dialPress('6')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">6</button>
        <button onclick="dialPress('7')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">7</button>
        <button onclick="dialPress('8')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">8</button>
        <button onclick="dialPress('9')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">9</button>
        <button onclick="dialPress('*')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">*</button>
        <button onclick="dialPress('0')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">0</button>
        <button onclick="dialPress('#')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-xl font-semibold text-white active:scale-95 transition">#</button>
      </div>
      <div class="flex items-center gap-3 w-full max-w-xs">
        <button onclick="dialPress('+')" class="h-12 w-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-lg font-bold text-white">+</button>
        <button onclick="placeOutboundCall()" class="flex-1 h-12 rounded-2xl bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-sm font-bold text-white shadow-lg transition active:scale-95">Call</button>
        <button onclick="document.getElementById('dialInput').value = document.getElementById('dialInput').value.slice(0,-1)" class="h-12 w-12 rounded-2xl bg-slate-800/80 hover:bg-slate-700 text-sm font-bold text-slate-300">⌫</button>
      </div>
      <div class="flex flex-wrap items-center justify-center gap-2 pt-1 text-[11px]">
        <button onclick="selectVoicePreset('Normal', 0)" class="preset-btn px-3 py-1 rounded-full bg-sky-500/20 border border-sky-400/30 text-sky-200">Normal</button>
        <button onclick="selectVoicePreset('Military Radio', -1)" class="preset-btn px-3 py-1 rounded-full bg-slate-800 border border-white/10 text-slate-300">Military Radio</button>
        <button onclick="selectVoicePreset('Deep', -3)" class="preset-btn px-3 py-1 rounded-full bg-slate-800 border border-white/10 text-slate-300">Deep</button>
      </div>
    </section>

    <!-- TAB: MESSAGES -->
    <section id="tab-messages" class="hidden flex-1 glass border border-blue-400/20 rounded-[2rem] p-4 flex flex-col gap-3 min-h-0">
      <div class="flex gap-2 shrink-0">
        <input id="smsToInput" type="text" placeholder="Recipient e.g. +12025550199"
          class="flex-1 min-w-0 rounded-xl bg-slate-950/80 border border-blue-400/25 px-3 py-2 text-xs text-white focus:outline-none focus:border-sky-400" />
        <button onclick="startNewThread()" class="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-sky-200">New</button>
      </div>
      <div id="messagesList" class="flex-1 overflow-y-auto space-y-2 p-2 rounded-2xl bg-slate-950/40 min-h-0"></div>
      <div id="smsStatusText" class="text-[11px] text-sky-300 hidden"></div>
      <form onsubmit="sendSms(event)" class="flex gap-2 shrink-0">
        <input id="smsBodyInput" type="text" placeholder="Type SMS message..."
          class="flex-1 min-w-0 rounded-xl bg-slate-950/80 border border-blue-400/25 px-3 py-2.5 text-sm text-white focus:outline-none focus:border-sky-400" />
        <button type="submit" class="px-5 py-2.5 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 text-xs font-semibold text-white">Send</button>
      </form>
    </section>

    <!-- TAB: CALL LOGS -->
    <section id="tab-calls" class="hidden flex-1 glass border border-blue-400/20 rounded-[2rem] p-4 flex flex-col gap-3 min-h-0">
      <div class="flex items-center justify-between shrink-0">
        <h3 class="text-sm font-bold text-white">Recent Calls</h3>
        <button onclick="clearCallLogs()" class="px-3 py-1 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 text-xs font-semibold text-rose-300">Clear</button>
      </div>
      <div id="callsList" class="flex-1 overflow-y-auto space-y-2 p-2 rounded-2xl bg-slate-950/40 min-h-0"></div>
    </section>

    <!-- TAB: SETTINGS -->
    <section id="tab-settings" class="hidden flex-1 glass border border-blue-400/20 rounded-[2rem] p-5 overflow-y-auto">
      <form onsubmit="saveSettings(event)" class="max-w-md mx-auto space-y-4">
        <div class="flex items-center justify-between">
          <div>
            <div class="text-sm font-bold text-white">Settings &amp; Security</div>
            <div class="text-[11px] text-slate-400">Manage routing, alerts, and lock PIN</div>
          </div>
          <label class="flex items-center gap-2 text-xs text-slate-200">
            <input id="settingDnd" type="checkbox" class="rounded" />
            Do Not Disturb
          </label>
        </div>
        <div class="space-y-1">
          <label class="text-xs text-slate-300 font-semibold">Forward Calls To (optional backup)</label>
          <input id="settingForwardTo" type="text" placeholder="Leave blank for direct laptop WebRTC"
            class="w-full rounded-xl bg-slate-950/80 border border-blue-400/25 px-3 py-2.5 text-sm text-white focus:outline-none focus:border-sky-400" />
        </div>
        <div class="space-y-1">
          <label class="text-xs text-slate-300 font-semibold">Auto Reply Message</label>
          <textarea id="settingAutoReply" rows="2" placeholder="Optional auto-reply..."
            class="w-full rounded-xl bg-slate-950/80 border border-blue-400/25 px-3 py-2 text-sm text-white focus:outline-none focus:border-sky-400"></textarea>
        </div>
        <div class="space-y-1">
          <label class="text-xs text-slate-300 font-semibold">New PIN (leave blank to keep current)</label>
          <input id="settingNewPin" type="password" inputmode="numeric" maxlength="6" placeholder="••••"
            class="w-full rounded-xl bg-slate-950/80 border border-blue-400/25 px-3 py-2.5 text-sm text-white focus:outline-none focus:border-sky-400" />
        </div>
        <div id="settingsStatusText" class="text-xs text-center hidden"></div>
        <button type="submit" class="w-full py-3 rounded-2xl bg-gradient-to-r from-sky-500 to-blue-600 hover:from-sky-400 hover:to-blue-500 text-sm font-semibold text-white shadow-lg transition">
          Save Settings
        </button>
      </form>
    </section>
  </main>

  <!-- Active Call Overlay -->
  <div id="activeCallOverlay" class="hidden fixed inset-0 z-40 ambient-bg flex flex-col items-center justify-center p-6 gap-6">
    <div class="text-center space-y-2">
      <div id="callStatusText" class="inline-block px-4 py-1 rounded-full bg-emerald-500/20 border border-emerald-400/30 text-emerald-300 text-xs font-bold uppercase tracking-widest">Calling...</div>
      <div id="callNumberText" class="text-3xl font-extrabold text-white tracking-wider">+1</div>
      <div id="callTimerText" class="text-sm font-mono text-slate-300">00:00</div>
      <div id="callPresetText" class="text-xs text-sky-300">Voice Effect: Normal</div>
      <div id="callHintText" class="text-xs text-amber-300 max-w-xs mx-auto"></div>
    </div>
    <div class="flex items-center gap-4">
      <button id="muteBtn" onclick="toggleMute()" class="w-14 h-14 rounded-full bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white">Mute</button>
      <button onclick="endActiveCall()" class="w-16 h-16 rounded-full bg-rose-600 hover:bg-rose-500 text-xs font-bold text-white shadow-xl">End</button>
      <button id="speakerBtn" onclick="toggleSpeaker()" class="w-14 h-14 rounded-full bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white">Speaker</button>
    </div>
  </div>

  <!-- Incoming Call Modal -->
  <div id="incomingCallModal" class="hidden fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-md flex items-center justify-center p-4">
    <div class="w-full max-w-xs glass border border-sky-400/30 rounded-[2rem] p-6 text-center space-y-5 shadow-2xl">
      <div class="text-xs font-bold uppercase tracking-widest text-sky-300 animate-pulse">Incoming Call</div>
      <div id="incomingFromText" class="text-2xl font-extrabold text-white">+1</div>
      <div class="flex gap-3">
        <button onclick="declineIncomingCall()" class="flex-1 py-3 rounded-2xl bg-rose-600 hover:bg-rose-500 text-sm font-bold text-white">Decline</button>
        <button onclick="answerIncomingCall()" class="flex-1 py-3 rounded-2xl bg-emerald-600 hover:bg-emerald-500 text-sm font-bold text-white">Answer</button>
      </div>
    </div>
  </div>

  <audio id="remoteAudio" autoplay playsinline></audio>

  <script>
    let authToken = localStorage.getItem("vn_auth_token") || "";
    let telnyxClient = null;
    let webrtcReady = false;
    let activeCallObj = null;
    let activeCallControlId = null;
    let callTimerInterval = null;
    let callStatusPollInterval = null;
    let callSeconds = 0;
    let ringInterval = null;
    let audioCtx = null;
    let isMuted = false;
    let isSpeaker = true;
    let currentVoicePreset = "Normal";
    let currentPitch = 0;
    let notifications = [];
    let seenIncomingCallIds = new Set();
    let seenInboundMsgIds = new Set();
    let incomingCallId = null;
    let incomingFromNumber = "";
    let pollInterval = null;

    function escapeHtml(s) {
      return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }

    // ---------------- PIN Lock Pad ----------------
    function pinPress(d) {
      const inp = document.getElementById("pinInput");
      if (inp && inp.value.length < 6) inp.value += d;
    }
    function pinClear() {
      const inp = document.getElementById("pinInput");
      if (inp) inp.value = "";
    }
    function pinBackspace() {
      const inp = document.getElementById("pinInput");
      if (inp) inp.value = inp.value.slice(0, -1);
    }

    async function unlockApp(e) {
      if (e) e.preventDefault();
      const pin = document.getElementById("pinInput").value.trim();
      const err = document.getElementById("pinError");
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin }),
        });
        if (!res.ok) {
          err.classList.remove("hidden");
          return;
        }
        const data = await res.json();
        authToken = data.token;
        localStorage.setItem("vn_auth_token", authToken);
        err.classList.add("hidden");
        document.getElementById("pinInput").value = "";
        document.getElementById("lockScreen").classList.add("hidden");
        onUnlocked();
      } catch (ex) {
        err.classList.remove("hidden");
      }
    }

    function lockApp() {
      authToken = "";
      localStorage.removeItem("vn_auth_token");
      if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
      stopRingTone();
      document.getElementById("lockScreen").classList.remove("hidden");
    }

    async function apiFetch(url, options = {}) {
      const headers = Object.assign({}, options.headers || {});
      if (authToken) headers["Authorization"] = "Bearer " + authToken;
      const res = await fetch(url, Object.assign({}, options, { headers }));
      if (res.status === 401) {
        lockApp();
      }
      return res;
    }

    function onUnlocked() {
      loadSettings();
      loadMessages();
      loadCalls();
      initWebRTC();
      if (pollInterval) clearInterval(pollInterval);
      pollInterval = setInterval(pollAllAlerts, 3000);
    }

    // ---------------- Tabs ----------------
    function switchTab(tab) {
      ["dialer", "messages", "calls", "settings"].forEach((t) => {
        document.getElementById("tab-" + t).classList.toggle("hidden", t !== tab);
        const btn = document.getElementById("tabBtn-" + t);
        if (t === tab) {
          btn.className = "flex-1 py-2 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 text-white text-xs font-semibold transition";
        } else {
          btn.className = "flex-1 py-2 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition";
        }
      });
      if (tab === "messages") loadMessages();
      if (tab === "calls") loadCalls();
      if (tab === "settings") loadSettings();
    }

    // ---------------- Dialer & Voice Presets ----------------
    function dialPress(ch) {
      const inp = document.getElementById("dialInput");
      if (inp) inp.value += ch;
    }

    function selectVoicePreset(name, pitch) {
      currentVoicePreset = name;
      currentPitch = pitch;
      document.getElementById("callPresetText").textContent = `Voice Effect: ${name} (${pitch} st)`;
    }

    // ---------------- Notifications ----------------
    function toggleNotifPanel() {
      document.getElementById("notifPanel").classList.toggle("hidden");
    }
    function clearNotifs() {
      notifications = [];
      renderNotifList();
    }
    function pushNotification(title, body) {
      notifications.unshift({ title, body, time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) });
      renderNotifList();
    }
    function renderNotifList() {
      const badge = document.getElementById("notifBadge");
      const list = document.getElementById("notifList");
      if (notifications.length > 0) {
        badge.textContent = String(notifications.length);
        badge.classList.remove("hidden");
        list.innerHTML = notifications.map((n) =>
          `<div class="p-2.5 rounded-xl bg-slate-900/80 border border-white/10"><div class="flex justify-between font-semibold text-white"><span>${escapeHtml(n.title)}</span><span class="text-[10px] text-slate-400">${n.time}</span></div><div class="text-slate-300 mt-0.5">${escapeHtml(n.body)}</div></div>`
        ).join("");
      } else {
        badge.classList.add("hidden");
        list.innerHTML = `<div class="text-center text-slate-400 py-4">No notifications yet.</div>`;
      }
    }

    // ---------------- Settings ----------------
    async function loadSettings() {
      try {
        const res = await apiFetch("/api/settings");
        if (!res.ok) return;
        const d = await res.json();
        document.getElementById("settingDnd").checked = !!d.dnd;
        document.getElementById("settingForwardTo").value = d.forward_to || "";
        document.getElementById("settingAutoReply").value = d.auto_reply || "";
      } catch (e) {}
    }

    async function saveSettings(e) {
      e.preventDefault();
      const st = document.getElementById("settingsStatusText");
      st.classList.remove("hidden", "text-emerald-300", "text-rose-400");
      st.textContent = "Saving...";
      try {
        const res = await apiFetch("/api/settings", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            dnd: document.getElementById("settingDnd").checked,
            forward_to: document.getElementById("settingForwardTo").value.trim(),
            auto_reply: document.getElementById("settingAutoReply").value.trim(),
            new_pin: document.getElementById("settingNewPin").value.trim(),
          }),
        });
        if (res.ok) {
          document.getElementById("settingNewPin").value = "";
          st.classList.add("text-emerald-300");
          st.textContent = "Settings saved!";
        } else {
          const d = await res.json().catch(() => ({}));
          st.classList.add("text-rose-400");
          st.textContent = d.detail || "Failed to save settings.";
        }
      } catch (ex) {
        st.classList.add("text-rose-400");
        st.textContent = "Network error while saving settings.";
      }
    }

    // ---------------- Messages (SMS) ----------------
    function startNewThread() {
      document.getElementById("smsToInput").value = "";
      document.getElementById("smsToInput").focus();
    }

    async function loadMessages() {
      try {
        const res = await apiFetch("/api/messages");
        if (!res.ok) return;
        const d = await res.json();
        const box = document.getElementById("messagesList");
        const msgs = d.messages || [];
        if (msgs.length === 0) {
          box.innerHTML = `<div class="text-center text-xs text-slate-400 py-8">No messages yet.</div>`;
          return;
        }
        box.innerHTML = msgs.map((m) => {
          const isOut = m.direction === "outbound";
          const align = isOut ? "justify-end" : "justify-start";
          const bubble = isOut ? "bg-sky-600/80 text-white" : "bg-slate-800 text-slate-100 border border-white/10";
          const peer = isOut ? m.to : m.from;
          return `<div class="flex ${align}"><div class="max-w-[82%] px-3.5 py-2 rounded-2xl ${bubble} text-xs"><div class="text-[10px] opacity-70 mb-0.5">${escapeHtml(peer)}</div><div>${escapeHtml(m.body)}</div></div></div>`;
        }).join("");
        box.scrollTop = box.scrollHeight;
      } catch (e) {}
    }

    async function sendSms(e) {
      e.preventDefault();
      const to = document.getElementById("smsToInput").value.trim();
      const body = document.getElementById("smsBodyInput").value.trim();
      const st = document.getElementById("smsStatusText");
      if (!to || !body) return;
      st.classList.remove("hidden", "text-emerald-300", "text-rose-400");
      st.textContent = "Sending...";
      try {
        const res = await apiFetch("/api/messages/send", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ to, body }),
        });
        const d = await res.json().catch(() => ({}));
        if (res.ok) {
          document.getElementById("smsBodyInput").value = "";
          st.classList.add("text-emerald-300");
          st.textContent = "Message sent!";
          loadMessages();
        } else {
          st.classList.add("text-rose-400");
          st.textContent = d.detail || "Failed to send SMS.";
        }
      } catch (ex) {
        st.classList.add("text-rose-400");
        st.textContent = "Network error sending SMS.";
      }
    }

    // ---------------- Calls & WebRTC ----------------
    async function loadCalls() {
      try {
        const res = await apiFetch("/api/calls");
        if (!res.ok) return;
        const d = await res.json();
        const box = document.getElementById("callsList");
        const calls = (d.calls || []).slice().reverse();
        if (calls.length === 0) {
          box.innerHTML = `<div class="text-center text-xs text-slate-400 py-8">No calls yet.</div>`;
          return;
        }
        box.innerHTML = calls.map((c) =>
          `<div class="p-3 rounded-xl bg-slate-900/70 border border-white/10 flex items-center justify-between text-xs"><div><div class="font-bold text-white">${escapeHtml(c.direction === 'outbound' ? c.to : c.from)}</div><div class="text-[10px] text-slate-400">${escapeHtml(c.direction)} • ${escapeHtml(c.status)}</div></div></div>`
        ).join("");
      } catch (e) {}
    }

    async function clearCallLogs() {
      await apiFetch("/api/calls", { method: "DELETE" });
      loadCalls();
    }

    function playRingTonePulse() {
      try {
        if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.type = "sine";
        osc.frequency.value = 440;
        gain.gain.value = 0.08;
        osc.connect(gain);
        gain.connect(audioCtx.destination);
        osc.start();
        setTimeout(() => { try { osc.stop(); } catch (e) {} }, 400);
      } catch (e) {}
    }

    function stopRingTone() {
      if (ringInterval) { clearInterval(ringInterval); ringInterval = null; }
    }

    function startConnectedTimer() {
      stopRingTone();
      if (callTimerInterval) return;
      document.getElementById("callStatusText").textContent = "Connected";
      callTimerInterval = setInterval(() => {
        callSeconds += 1;
        const m = String(Math.floor(callSeconds / 60)).padStart(2, "0");
        const s = String(callSeconds % 60).padStart(2, "0");
        document.getElementById("callTimerText").textContent = `${m}:${s}`;
      }, 1000);
    }

    function startRingingUI(num, callSid, liveMode, skipRing = false) {
      activeCallControlId = callSid;
      callSeconds = 0;
      document.getElementById("callNumberText").textContent = num;
      document.getElementById("callTimerText").textContent = "00:00";
      document.getElementById("callPresetText").textContent = `Voice Effect: ${currentVoicePreset} (${currentPitch} st)`;
      document.getElementById("callHintText").textContent = liveMode ? "" : "Waiting for Telnyx call.answered webhook...";
      document.getElementById("activeCallOverlay").classList.remove("hidden");

      stopRingTone();
      if (skipRing) {
        document.getElementById("callStatusText").textContent = "Connected";
        startConnectedTimer();
      } else {
        document.getElementById("callStatusText").textContent = "Calling...";
        playRingTonePulse();
        ringInterval = setInterval(playRingTonePulse, 3000);
      }
    }

    async function initWebRTC() {
      const statusEl = document.getElementById("webrtcStatus");
      try {
        const res = await apiFetch("/api/telnyx/webrtc-token");
        if (!res.ok) {
          statusEl.textContent = "Bridge mode (no WebRTC token)";
          return;
        }
        const data = await res.json();
        if (!window.TelnyxWebRTC || !data.token) {
          statusEl.textContent = "Bridge mode";
          return;
        }
        telnyxClient = new TelnyxWebRTC.TelnyxRTC({ login_token: data.token });
        telnyxClient.remoteElement = "remoteAudio";
        telnyxClient.on("telnyx.ready", () => {
          webrtcReady = true;
          statusEl.textContent = "WebRTC Ready (laptop audio)";
          statusEl.className = "text-[10px] text-emerald-300 truncate";
          console.log("[WebRTC] Connected and ready for two-way laptop audio.");
        });
        telnyxClient.on("telnyx.notification", (notification) => {
          if (notification.type === "callUpdate") {
            const call = notification.call;
            if (call.state === "active") {
              stopRingTone();
              startConnectedTimer();
            } else if (call.state === "hangup" || call.state === "destroy") {
              resetCallUI();
            } else if (call.state === "ringing" && call.direction === "inbound") {
              activeCallObj = call;
              showIncomingCallModal(call.options.remoteCallerNumber || "Unknown", call.id);
            }
          }
        });
        telnyxClient.connect();
      } catch (e) {
        console.warn("[WebRTC] Init failed:", e);
        statusEl.textContent = "Bridge mode";
      }
    }

    async function placeOutboundCall() {
      let num = document.getElementById("dialInput").value.trim();
      if (!num) return;
      if (!num.startsWith("+")) num = "+1" + num.replace(/\D/g, "");
      if (webrtcReady && telnyxClient) {
        try {
          activeCallObj = telnyxClient.newCall({ destinationNumber: num, audio: true, video: false });
          startRingingUI(num, activeCallObj.id || "webrtc", true, false);
          return;
        } catch (e) {
          console.warn("[WebRTC] newCall failed, falling back to API:", e);
        }
      }
      try {
        const res = await apiFetch("/api/calls/outbound", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ to: num }),
        });
        const d = await res.json();
        if (res.ok && d.call) {
          startRingingUI(num, d.call.call_control_id, false, false);
        }
      } catch (e) {}
    }

    function showIncomingCallModal(fromNum, callId) {
      incomingFromNumber = fromNum;
      incomingCallId = callId;
      document.getElementById("incomingFromText").textContent = fromNum;
      document.getElementById("incomingCallModal").classList.remove("hidden");
      stopRingTone();
      playRingTonePulse();
      ringInterval = setInterval(playRingTonePulse, 3000);
    }

    async function answerIncomingCall() {
      stopRingTone();
      document.getElementById("incomingCallModal").classList.add("hidden");
      if (activeCallObj && typeof activeCallObj.answer === "function") {
        activeCallObj.answer();
        startRingingUI(incomingFromNumber, incomingCallId, true, true);
        return;
      }
      startRingingUI(incomingFromNumber, incomingCallId, false, true);
      await apiFetch("/api/calls/answer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ call_control_id: incomingCallId }),
      });
    }

    async function declineIncomingCall() {
      stopRingTone();
      document.getElementById("incomingCallModal").classList.add("hidden");
      if (activeCallObj && typeof activeCallObj.hangup === "function") {
        activeCallObj.hangup();
      } else if (incomingCallId) {
        await apiFetch("/api/calls/hangup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ call_control_id: incomingCallId }),
        });
      }
      resetCallUI();
    }

    async function endActiveCall() {
      stopRingTone();
      if (activeCallObj && typeof activeCallObj.hangup === "function") {
        activeCallObj.hangup();
      } else if (activeCallControlId) {
        await apiFetch("/api/calls/hangup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ call_control_id: activeCallControlId }),
        });
      }
      resetCallUI();
    }

    function resetCallUI() {
      stopRingTone();
      if (callTimerInterval) { clearInterval(callTimerInterval); callTimerInterval = null; }
      if (callStatusPollInterval) { clearInterval(callStatusPollInterval); callStatusPollInterval = null; }
      activeCallObj = null;
      activeCallControlId = null;
      document.getElementById("activeCallOverlay").classList.add("hidden");
      document.getElementById("incomingCallModal").classList.add("hidden");
    }

    function toggleMute() {
      isMuted = !isMuted;
      if (activeCallObj && typeof activeCallObj.muteAudio === "function") {
        isMuted ? activeCallObj.muteAudio() : activeCallObj.unmuteAudio();
      }
      document.getElementById("muteBtn").textContent = isMuted ? "Muted" : "Mute";
    }

    function toggleSpeaker() {
      isSpeaker = !isSpeaker;
      const el = document.getElementById("remoteAudio");
      if (el) el.muted = !isSpeaker;
      document.getElementById("speakerBtn").textContent = isSpeaker ? "Speaker" : "Off";
    }

    // ---------------- Live Polling ----------------
    async function pollAllAlerts() {
      if (!authToken) return;
      try {
        const [mRes, cRes] = await Promise.all([apiFetch("/api/messages"), apiFetch("/api/calls")]);
        if (mRes.ok) {
          const md = await mRes.json();
          const msgs = md.messages || [];
          msgs.forEach((m) => {
            if (m.direction === "inbound" && m.id && !seenInboundMsgIds.has(m.id)) {
              seenInboundMsgIds.add(m.id);
              pushNotification("New SMS from " + m.from, m.body);
            }
          });
        }
        if (cRes.ok) {
          const cd = await cRes.json();
          const calls = cd.calls || [];
          calls.forEach((c) => {
            if (c.direction === "inbound" && c.status === "ringing" && !seenIncomingCallIds.has(c.call_control_id)) {
              seenIncomingCallIds.add(c.call_control_id);
              showIncomingCallModal(c.from, c.call_control_id);
            }
            if (activeCallControlId && c.call_control_id === activeCallControlId) {
              if (c.status === "answered") startConnectedTimer();
              if (c.status === "completed") resetCallUI();
            }
          });
        }
      } catch (e) {}
    }

    // Boot
    if (authToken) {
      document.getElementById("lockScreen").classList.add("hidden");
      onUnlocked();
    }
  </script>
</body>
</html>"""
    return HTMLResponse(content=html)