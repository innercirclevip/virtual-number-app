import os
import secrets
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

import httpx
from fastapi import FastAPI, HTTPException, Depends, Request, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

TELNYX_API_KEY = os.getenv("TELNYX_API_KEY", "").strip()
TELNYX_CONNECTION_ID = os.getenv("TELNYX_CONNECTION_ID", "").strip()
TELNYX_CREDENTIAL_CONNECTION_ID = os.getenv("TELNYX_CREDENTIAL_CONNECTION_ID", "").strip()
TELNYX_FROM_NUMBER = os.getenv("TELNYX_FROM_NUMBER", "+12024577154").strip()
APP_PIN = os.getenv("APP_PIN", "1524").strip() or "1524"

ACTIVE_TOKENS = set()
SETTINGS_STATE: Dict[str, Any] = {
    "dnd": False,
    "forward_to": "",
    "auto_reply": "",
    "pin": APP_PIN,
}
MESSAGES_LOG: List[Dict[str, Any]] = []
CALLS_LOG: List[Dict[str, Any]] = []
CONTACTS_LIST: List[Dict[str, Any]] = []
PORTAL_STATE: Dict[str, Any] = {
    "access_code": "US-COMP-88291-B",
    "pending_amount": "$0.00",
    "messages": [
        {
            "sender": "agent",
            "body": "Hello customer, please present your customer ID code so we can assist you.",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    ],
}

app = FastAPI(title="Virtual Number & Portal")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Aura AI sub-app if aura_server.py is present
try:
    from aura_server import app as aura_app
    app.mount("/aura", aura_app)
except Exception as e:
    print(f"Warning: Could not mount /aura: {e}")


def verify_auth(authorization: Optional[str] = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
    token = authorization.replace("Bearer ", "", 1).strip()
    if token not in ACTIVE_TOKENS:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return token


class LoginRequest(BaseModel):
    pin: str


@app.get("/portal", response_class=HTMLResponse)
async def serve_portal():
    portal_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "portal_preview.html")
    if os.path.exists(portal_path):
        return FileResponse(portal_path)
    raise HTTPException(status_code=404, detail="portal_preview.html not found on server")


class SettingsRequest(BaseModel):
    dnd: bool = False
    forward_to: str = ""
    auto_reply: str = ""
    new_pin: Optional[str] = None


class SendSmsRequest(BaseModel):
    to: str
    subject: str = ""
    body: str


class OutboundCallRequest(BaseModel):
    to: str


class CallActionRequest(BaseModel):
    call_control_id: str


class PortalMessageRequest(BaseModel):
    client_id: str = "default"
    sender: str = "client"
    body: str


class PortalAmountRequest(BaseModel):
    amount: str


class PortalCodeRequest(BaseModel):
    access_code: str


class ContactRequest(BaseModel):
    name: str
    phone: str


@app.get("/api/contacts")
async def list_contacts(_: str = Depends(verify_auth)):
    return {"contacts": CONTACTS_LIST}


@app.post("/api/contacts")
async def add_contact(req: ContactRequest, _: str = Depends(verify_auth)):
    name = req.name.strip()
    phone = req.phone.strip()
    if not name or not phone:
        raise HTTPException(status_code=400, detail="Contact name and phone are required.")
    entry = {"id": secrets.token_hex(4), "name": name, "phone": phone}
    CONTACTS_LIST.append(entry)
    return {"status": "saved", "contact": entry}


@app.delete("/api/contacts/{contact_id}")
async def delete_contact(contact_id: str, _: str = Depends(verify_auth)):
    global CONTACTS_LIST
    CONTACTS_LIST = [c for c in CONTACTS_LIST if c.get("id") != contact_id]
    return {"status": "deleted"}


@app.post("/api/auth/login")
async def login(req: LoginRequest):
    if req.pin.strip() != SETTINGS_STATE["pin"]:
        raise HTTPException(status_code=401, detail="Invalid PIN")
    token = secrets.token_hex(24)
    ACTIVE_TOKENS.add(token)
    return {"token": token}


@app.get("/api/telnyx/webrtc-token")
async def get_webrtc_token(_: str = Depends(verify_auth)):
    if not TELNYX_API_KEY:
        raise HTTPException(status_code=400, detail="TELNYX_API_KEY is not set in Render.")
    if not TELNYX_CREDENTIAL_CONNECTION_ID:
        raise HTTPException(
            status_code=400,
            detail="TELNYX_CREDENTIAL_CONNECTION_ID is not set in Render.",
        )

    headers = {
        "Authorization": f"Bearer {TELNYX_API_KEY}",
        "Content-Type": "application/json",
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"https://api.telnyx.com/v2/telephony_credentials/{TELNYX_CREDENTIAL_CONNECTION_ID}/token",
                headers=headers,
            )
            if resp.status_code < 400 and resp.text.strip():
                return {"token": resp.text.strip()}

            cred_resp = await client.post(
                "https://api.telnyx.com/v2/telephony_credentials",
                headers=headers,
                json={"connection_id": TELNYX_CREDENTIAL_CONNECTION_ID},
            )
            if cred_resp.status_code >= 400:
                raise HTTPException(
                    status_code=cred_resp.status_code,
                    detail=f"Telnyx credential create error: {cred_resp.text}",
                )

            cred_id = cred_resp.json().get("data", {}).get("id")
            if not cred_id:
                raise HTTPException(status_code=500, detail="Telnyx did not return a credential ID.")

            tok_resp = await client.post(
                f"https://api.telnyx.com/v2/telephony_credentials/{cred_id}/token",
                headers=headers,
            )
            if tok_resp.status_code >= 400:
                raise HTTPException(status_code=tok_resp.status_code, detail=f"Telnyx token error: {tok_resp.text}")

            return {"token": tok_resp.text.strip()}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/settings")
async def get_settings(_: str = Depends(verify_auth)):
    return {
        "dnd": SETTINGS_STATE["dnd"],
        "forward_to": SETTINGS_STATE["forward_to"],
        "auto_reply": SETTINGS_STATE["auto_reply"],
    }


@app.post("/api/settings")
async def save_settings(req: SettingsRequest, _: str = Depends(verify_auth)):
    SETTINGS_STATE["dnd"] = bool(req.dnd)
    SETTINGS_STATE["forward_to"] = req.forward_to.strip()
    SETTINGS_STATE["auto_reply"] = req.auto_reply.strip()
    if req.new_pin and req.new_pin.strip():
        SETTINGS_STATE["pin"] = req.new_pin.strip()
    return {
        "status": "saved",
        "dnd": SETTINGS_STATE["dnd"],
        "forward_to": SETTINGS_STATE["forward_to"],
        "auto_reply": SETTINGS_STATE["auto_reply"],
    }


@app.get("/api/messages")
async def list_messages(_: str = Depends(verify_auth)):
    return {"messages": MESSAGES_LOG[-500:]}


@app.post("/api/messages/send")
async def send_sms(req: SendSmsRequest, _: str = Depends(verify_auth)):
    if not TELNYX_API_KEY:
        raise HTTPException(status_code=400, detail="TELNYX_API_KEY is not configured.")
    to_num = req.to.strip()
    subject = req.subject.strip()
    body = req.body.strip()
    if not to_num or not body:
        raise HTTPException(status_code=400, detail="Destination number and message body are required.")

    full_text = f"[{subject}] {body}" if subject else body

    headers = {
        "Authorization": f"Bearer {TELNYX_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {"from": TELNYX_FROM_NUMBER, "to": to_num, "text": full_text}
    if subject:
        payload["subject"] = subject
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post("https://api.telnyx.com/v2/messages", headers=headers, json=payload)
            if resp.status_code >= 400:
                raise HTTPException(status_code=resp.status_code, detail=f"Telnyx SMS error: {resp.text}")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    entry = {
        "id": secrets.token_hex(6),
        "direction": "outbound",
        "from": TELNYX_FROM_NUMBER,
        "to": to_num,
        "subject": subject,
        "body": body,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    MESSAGES_LOG.append(entry)
    return {"status": "sent", "message": entry}


@app.get("/api/calls")
async def list_calls(_: str = Depends(verify_auth)):
    return {"calls": CALLS_LOG[-200:]}


@app.delete("/api/calls")
async def clear_calls(_: str = Depends(verify_auth)):
    CALLS_LOG.clear()
    return {"status": "cleared"}


@app.post("/api/calls/outbound")
async def place_outbound_call(req: OutboundCallRequest, _: str = Depends(verify_auth)):
    if not TELNYX_API_KEY or not TELNYX_CONNECTION_ID:
        raise HTTPException(status_code=400, detail="Telnyx Voice API is not configured.")
    to_num = req.to.strip()
    if not to_num:
        raise HTTPException(status_code=400, detail="Destination number is required.")

    headers = {
        "Authorization": f"Bearer {TELNYX_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {"connection_id": TELNYX_CONNECTION_ID, "to": to_num, "from": TELNYX_FROM_NUMBER}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post("https://api.telnyx.com/v2/calls", headers=headers, json=payload)
            if resp.status_code >= 400:
                raise HTTPException(status_code=resp.status_code, detail=f"Telnyx Call error: {resp.text}")
            data = resp.json().get("data", {})
            call_control_id = data.get("call_control_id", "")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    entry = {
        "id": call_control_id or secrets.token_hex(6),
        "call_control_id": call_control_id,
        "direction": "outbound",
        "from": TELNYX_FROM_NUMBER,
        "to": to_num,
        "status": "ringing",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    CALLS_LOG.append(entry)
    return {"status": "initiated", "call": entry}


@app.post("/api/calls/answer")
async def answer_call(req: CallActionRequest, _: str = Depends(verify_auth)):
    if not TELNYX_API_KEY:
        raise HTTPException(status_code=400, detail="TELNYX_API_KEY missing.")
    headers = {"Authorization": f"Bearer {TELNYX_API_KEY}", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"https://api.telnyx.com/v2/calls/{req.call_control_id}/actions/answer",
                headers=headers,
                json={},
            )
            for c in CALLS_LOG:
                if c.get("call_control_id") == req.call_control_id:
                    c["status"] = "answered"
            return {"status": "answered", "telnyx_status": resp.status_code}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/calls/hangup")
async def hangup_call(req: CallActionRequest, _: str = Depends(verify_auth)):
    if not TELNYX_API_KEY:
        raise HTTPException(status_code=400, detail="TELNYX_API_KEY missing.")
    headers = {"Authorization": f"Bearer {TELNYX_API_KEY}", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"https://api.telnyx.com/v2/calls/{req.call_control_id}/actions/hangup",
                headers=headers,
                json={},
            )
            for c in CALLS_LOG:
                if c.get("call_control_id") == req.call_control_id:
                    c["status"] = "ended"
            return {"status": "ended", "telnyx_status": resp.status_code}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/webhooks/telnyx")
async def telnyx_webhook(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"status": "ignored"})

    data = body.get("data", {})
    event_type = data.get("event_type", "")
    payload = data.get("payload", {})

    if event_type == "message.received":
        from_num = (payload.get("from") or {}).get("phone_number", "")
        to_list = payload.get("to") or []
        to_num = to_list[0].get("phone_number", TELNYX_FROM_NUMBER) if to_list else TELNYX_FROM_NUMBER
        text = payload.get("text", "")
        MESSAGES_LOG.append({
            "id": payload.get("id") or secrets.token_hex(6),
            "direction": "inbound",
            "from": from_num,
            "to": to_num,
            "body": text,
            "created_at": datetime.now(timezone.utc).isoformat(),
        })
    elif event_type == "call.initiated":
        ccid = payload.get("call_control_id", "")
        direction = payload.get("direction", "incoming")
        from_num = payload.get("from", "")
        to_num = payload.get("to", TELNYX_FROM_NUMBER)
        if not any(c.get("call_control_id") == ccid for c in CALLS_LOG):
            CALLS_LOG.append({
                "id": ccid or secrets.token_hex(6),
                "call_control_id": ccid,
                "direction": "inbound" if direction == "incoming" else "outbound",
                "from": from_num,
                "to": to_num,
                "status": "ringing",
                "created_at": datetime.now(timezone.utc).isoformat(),
            })
    elif event_type == "call.answered":
        ccid = payload.get("call_control_id", "")
        for c in CALLS_LOG:
            if c.get("call_control_id") == ccid:
                c["status"] = "answered"
    elif event_type == "call.hangup":
        ccid = payload.get("call_control_id", "")
        for c in CALLS_LOG:
            if c.get("call_control_id") == ccid:
                c["status"] = "ended"

    return JSONResponse({"status": "ok"})


@app.get("/api/portal/state")
async def get_portal_state():
    return PORTAL_STATE


@app.post("/api/portal/messages")
async def add_portal_message(req: PortalMessageRequest):
    entry = {"sender": req.sender, "body": req.body, "created_at": datetime.now(timezone.utc).isoformat()}
    PORTAL_STATE["messages"].append(entry)
    return {"status": "ok", "message": entry}


@app.post("/api/portal/amount")
async def update_portal_amount(req: PortalAmountRequest, _: str = Depends(verify_auth)):
    PORTAL_STATE["pending_amount"] = req.amount.strip() or "$0.00"
    return {"status": "ok", "pending_amount": PORTAL_STATE["pending_amount"]}


@app.post("/api/portal/code")
async def update_portal_code(req: PortalCodeRequest, _: str = Depends(verify_auth)):
    PORTAL_STATE["access_code"] = req.access_code.strip().upper()
    return {"status": "ok", "access_code": PORTAL_STATE["access_code"]}


@app.get("/", response_class=HTMLResponse)
async def serve_app():
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <title>Virtual Number &amp; Portal</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    (function loadTelnyxSDK() {{
      const urls = [
        "https://cdn.jsdelivr.net/npm/@telnyx/webrtc@2.11.4/lib/bundle.js",
        "https://unpkg.com/@telnyx/webrtc@2.11.4/lib/bundle.js",
        "https://cdn.jsdelivr.net/npm/@telnyx/webrtc/lib/bundle.js"
      ];
      window.__telnyxSdkReady = new Promise((resolve) => {{
        let idx = 0;
        function tryNext() {{
          if (window.TelnyxWebRTC || window.TelnyxRTC) {{
            resolve(true);
            return;
          }}
          if (idx >= urls.length) {{
            resolve(false);
            return;
          }}
          const s = document.createElement("script");
          s.src = urls[idx++];
          s.async = true;
          s.onload = () => setTimeout(() => {{
            if (window.TelnyxWebRTC || window.TelnyxRTC) resolve(true);
            else tryNext();
          }}, 150);
          s.onerror = tryNext;
          document.head.appendChild(s);
        }}
        tryNext();
      }});
    }})();
  </script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
    body {{ font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; }}
    .ambient-bg {{
      background:
        radial-gradient(circle at 15% 12%, rgba(34, 197, 94, 0.14), transparent 36%),
        radial-gradient(circle at 86% 18%, rgba(56, 189, 248, 0.14), transparent 38%),
        linear-gradient(180deg, rgba(6, 18, 28, 0.94) 0%, rgba(4, 11, 18, 0.98) 100%),
        repeating-linear-gradient(
          0deg,
          rgba(34, 197, 94, 0.03) 0px,
          rgba(34, 197, 94, 0.03) 1px,
          transparent 1px,
          transparent 4px
        );
      background-color: #040d14;
    }}
    .glass {{
      background: rgba(9, 24, 36, 0.82);
      backdrop-filter: blur(22px);
      -webkit-backdrop-filter: blur(22px);
    }}
  </style>
</head>
<body class="ambient-bg text-slate-100 min-h-screen flex flex-col">

  <div id="lockScreen" class="fixed inset-0 z-50 ambient-bg flex items-center justify-center p-4">
    <div class="w-full max-w-xs glass border border-blue-400/25 rounded-[2rem] p-6 shadow-2xl space-y-5 text-center">
      <div class="space-y-1">
        <div class="w-12 h-12 mx-auto rounded-2xl bg-gradient-to-br from-sky-500 to-blue-600 flex items-center justify-center font-bold text-white text-sm shadow-lg">VN</div>
        <h2 class="text-lg font-bold text-white">Virtual Number</h2>
        <p class="text-xs text-slate-400">Enter your PIN to unlock</p>
      </div>
      <form onsubmit="unlockApp(event)" class="space-y-4">
        <input id="pinInput" type="password" inputmode="numeric" placeholder="••••" class="w-full text-center tracking-[0.5em] text-2xl font-bold rounded-2xl bg-slate-950/75 border border-blue-400/25 py-3 text-white focus:outline-none focus:border-sky-400" />
        <p id="pinError" class="text-xs text-rose-400 hidden">Incorrect PIN. Try again.</p>
        <div class="grid grid-cols-3 gap-2.5">
          <button type="button" onclick="pinTap('1')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">1</button>
          <button type="button" onclick="pinTap('2')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">2</button>
          <button type="button" onclick="pinTap('3')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">3</button>
          <button type="button" onclick="pinTap('4')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">4</button>
          <button type="button" onclick="pinTap('5')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">5</button>
          <button type="button" onclick="pinTap('6')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">6</button>
          <button type="button" onclick="pinTap('7')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">7</button>
          <button type="button" onclick="pinTap('8')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">8</button>
          <button type="button" onclick="pinTap('9')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">9</button>
          <button type="button" onclick="pinClear()" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-xs font-semibold text-slate-300">CLR</button>
          <button type="button" onclick="pinTap('0')" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-lg font-semibold text-white">0</button>
          <button type="button" onclick="pinBackspace()" class="py-3 rounded-2xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-sm font-semibold text-slate-300">⌫</button>
        </div>
        <button type="submit" class="w-full py-3 rounded-2xl bg-gradient-to-r from-sky-500 to-blue-600 hover:from-sky-400 hover:to-blue-500 text-sm font-semibold text-white shadow-lg">Unlock</button>
      </form>
    </div>
  </div>

  <header class="border-b border-white/10 glass px-4 py-3 flex items-center justify-between gap-2 sticky top-0 z-20">
    <div class="flex items-center gap-3 min-w-0">
      <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-sky-500 to-blue-600 flex items-center justify-center font-bold text-white text-xs shrink-0">VN</div>
      <div class="min-w-0">
        <div class="text-sm font-bold text-white truncate">{TELNYX_FROM_NUMBER}</div>
        <div id="webrtcBadge" class="text-[11px] text-amber-300 truncate">Connecting WebRTC...</div>
      </div>
    </div>
    <div class="flex items-center gap-2">
      <button onclick="switchTab('dialer')" id="tab-dialer" class="px-3 py-1.5 rounded-xl bg-sky-500 text-white text-xs font-semibold">Dialer</button>
      <button onclick="switchTab('messages')" id="tab-messages" class="px-3 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium">Messages</button>
      <button onclick="switchTab('settings')" id="tab-settings" class="px-3 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium">Settings</button>
      <button onclick="lockApp()" class="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Lock</button>
    </div>
  </header>

  <main class="flex-1 w-full max-w-3xl mx-auto p-4 space-y-5">
    <section id="view-dialer" class="space-y-4">
      <div class="glass border border-blue-400/20 rounded-3xl p-5 space-y-4">
        <input id="dialInput" type="text" placeholder="+12025550199" class="w-full text-center text-2xl font-bold tracking-wider rounded-2xl bg-slate-950/75 border border-blue-400/25 py-3 text-white focus:outline-none focus:border-sky-400" />
        <div class="grid grid-cols-3 gap-2.5 max-w-xs mx-auto">
          <button onclick="dialTap('1')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">1</button>
          <button onclick="dialTap('2')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">2</button>
          <button onclick="dialTap('3')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">3</button>
          <button onclick="dialTap('4')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">4</button>
          <button onclick="dialTap('5')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">5</button>
          <button onclick="dialTap('6')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">6</button>
          <button onclick="dialTap('7')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">7</button>
          <button onclick="dialTap('8')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">8</button>
          <button onclick="dialTap('9')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">9</button>
          <button onclick="dialTap('+')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">+</button>
          <button onclick="dialTap('0')" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-lg font-semibold">0</button>
          <button onclick="dialBackspace()" class="py-3 rounded-2xl bg-slate-900/80 border border-white/10 text-sm font-semibold text-slate-300">⌫</button>
        </div>
        <div class="flex justify-center">
          <button onclick="placeCall()" class="px-10 py-3.5 rounded-full bg-gradient-to-r from-sky-500 to-blue-600 hover:from-sky-400 hover:to-blue-500 text-sm font-bold text-white shadow-lg">Call</button>
        </div>
      </div>

      <div class="glass border border-blue-400/20 rounded-3xl p-5 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-bold text-white">Recent Calls</h3>
          <button onclick="clearCallLogs()" class="text-xs text-rose-300 hover:text-rose-200">Clear</button>
        </div>
        <div id="callsList" class="space-y-2 text-xs text-slate-300">No calls yet.</div>
      </div>
    </section>

    <section id="view-messages" class="hidden space-y-4">
      <div class="glass border border-blue-400/20 rounded-3xl p-5 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-bold text-white">Contacts</h3>
          <span class="text-[11px] text-slate-400">Click a contact to fill number</span>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
          <input id="contactName" type="text" placeholder="Contact name" class="rounded-xl bg-slate-950/75 border border-blue-400/25 px-3 py-2 text-sm text-white focus:outline-none focus:border-sky-400" />
          <input id="contactPhone" type="text" placeholder="+12025550199" class="rounded-xl bg-slate-950/75 border border-blue-400/25 px-3 py-2 text-sm text-white focus:outline-none focus:border-sky-400" />
          <button type="button" onclick="saveContact()" class="rounded-xl bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/30 px-4 py-2 text-xs font-semibold text-sky-200">Add Contact</button>
        </div>
        <div id="contactsList" class="flex flex-wrap gap-2 text-xs text-slate-300">No contacts saved yet.</div>
      </div>

      <div class="glass border border-blue-400/20 rounded-3xl p-5 space-y-3">
        <h3 class="text-sm font-bold text-white">Send SMS</h3>
        <input id="smsTo" type="text" placeholder="+12025550199" class="w-full rounded-xl bg-slate-950/75 border border-blue-400/25 px-4 py-3 text-base text-white focus:outline-none focus:border-sky-400" />
        <input id="smsSubject" type="text" placeholder="Subject (optional)" class="w-full rounded-xl bg-slate-950/75 border border-blue-400/25 px-4 py-3 text-base text-white focus:outline-none focus:border-sky-400" />
        <textarea id="smsBody" rows="6" oninput="updateSmsCounter()" placeholder="Type your message..." class="w-full rounded-xl bg-slate-950/75 border border-blue-400/25 px-4 py-3 text-base leading-relaxed text-white focus:outline-none focus:border-sky-400 resize-y"></textarea>
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="space-y-0.5">
            <div id="smsCounter" class="text-[11px] text-slate-400">0 chars &bull; 0/10 SMS parts</div>
            <span id="smsFeedback" class="text-xs text-sky-300"></span>
          </div>
          <button type="button" onclick="sendSms()" class="px-6 py-2.5 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 hover:from-sky-400 hover:to-blue-500 text-sm font-semibold text-white">Send SMS</button>
        </div>
      </div>
      <div class="glass border border-blue-400/20 rounded-3xl p-5 space-y-3">
        <h3 class="text-sm font-bold text-white">Message History</h3>
        <div id="messagesList" class="space-y-2 text-xs text-slate-300">No messages yet.</div>
      </div>
    </section>

    <section id="view-settings" class="hidden space-y-4">
      <div class="glass border border-blue-400/20 rounded-3xl p-5 space-y-4">
        <h3 class="text-base font-bold text-white">Settings &amp; Security</h3>
        <label class="flex items-center justify-between p-3 rounded-2xl bg-slate-950/60 border border-white/10">
          <div>
            <div class="text-sm font-semibold text-white">Do Not Disturb</div>
            <div class="text-xs text-slate-400">Mute incoming rings &amp; alerts</div>
          </div>
          <input id="setDnd" type="checkbox" class="w-5 h-5 accent-sky-500" />
        </label>
        <div class="space-y-1">
          <label class="text-xs text-slate-300 font-semibold">Forward Calls To (optional)</label>
          <input id="setForward" type="text" placeholder="Leave blank for laptop WebRTC audio" class="w-full rounded-xl bg-slate-950/75 border border-blue-400/25 px-3.5 py-2.5 text-sm text-white" />
        </div>
        <div class="space-y-1">
          <label class="text-xs text-slate-300 font-semibold">Auto Reply Message</label>
          <textarea id="setAutoReply" rows="2" placeholder="Hey, I'm away right now..." class="w-full rounded-xl bg-slate-950/75 border border-blue-400/25 px-3.5 py-2.5 text-sm text-white"></textarea>
        </div>
        <div class="space-y-1">
          <label class="text-xs text-slate-300 font-semibold">New PIN (leave blank to keep current)</label>
          <input id="setNewPin" type="password" placeholder="••••" class="w-full rounded-xl bg-slate-950/75 border border-blue-400/25 px-3.5 py-2.5 text-sm text-white" />
        </div>
        <div class="flex items-center justify-between gap-2">
          <span id="settingsFeedback" class="text-xs text-sky-300"></span>
          <button onclick="saveSettings()" class="px-6 py-2.5 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 text-sm font-semibold text-white">Save Settings</button>
        </div>
      </div>
    </section>

  </main>

  <div id="callModal" class="hidden fixed inset-0 z-40 ambient-bg flex flex-col items-center justify-center p-6 text-center space-y-5">
    <div id="callBadge" class="px-4 py-1 rounded-full bg-emerald-500/20 border border-emerald-400/30 text-emerald-300 text-xs font-bold uppercase tracking-widest">Calling...</div>
    <div id="callNumber" class="text-3xl font-extrabold text-white tracking-wider">+1</div>
    <div id="callTimer" class="text-sm font-mono text-slate-300">00:00</div>
    <div id="callStatus" class="text-xs text-amber-300"></div>
    <div class="flex flex-wrap items-center justify-center gap-2 pt-1 max-w-md">
      <span class="text-[11px] uppercase tracking-wider text-emerald-300/80 font-semibold mr-1">Voice FX:</span>
      <button type="button" data-fx="none" onclick="setVoiceFx('none')" class="fx-btn px-3 py-1.5 rounded-full bg-emerald-500 text-slate-950 text-xs font-semibold">Normal</button>
      <button type="button" data-fx="military_radio" onclick="setVoiceFx('military_radio')" class="fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Military Radio</button>
      <button type="button" data-fx="deep_command" onclick="setVoiceFx('deep_command')" class="fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Deep Command</button>
      <button type="button" data-fx="military_voice" onclick="setVoiceFx('military_voice')" class="fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Military Voice</button>
      <button type="button" data-fx="deep" onclick="setVoiceFx('deep')" class="fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Deep</button>
      <button type="button" data-fx="warm" onclick="setVoiceFx('warm')" class="fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Warm</button>
      <button type="button" data-fx="bright" onclick="setVoiceFx('bright')" class="fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Bright</button>
      <button type="button" data-fx="robot" onclick="setVoiceFx('robot')" class="fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">Synth</button>
    </div>
    <div class="flex items-center gap-4 pt-4">
      <button id="answerBtn" onclick="answerIncomingCall()" class="hidden px-7 py-3.5 rounded-full bg-emerald-500 hover:bg-emerald-400 text-white text-sm font-bold shadow-lg">Answer</button>
      <button onclick="hangupActiveCall()" class="px-7 py-3.5 rounded-full bg-rose-500 hover:bg-rose-400 text-white text-sm font-bold shadow-lg">End Call</button>
    </div>
  </div>

  <audio id="remoteAudio" autoplay playsinline></audio>

  <script>
    let authToken = localStorage.getItem("vn_auth_token") || "";
    let telnyxClient = null;
    let webrtcReady = false;
    let webrtcInitDone = false;
    let activeWebRTCCall = null;
    let activeCallControlId = "";
    let ringInterval = null;
    let callTimerInterval = null;
    let callSeconds = 0;

    // Web Audio Voice FX state
    let voiceFxPreset = "none";
    let fxAudioCtx = null;
    let fxRawStream = null;
    let fxDest = null;
    let fxHighpass = null;
    let fxLowpass = null;
    let fxPeaking = null;
    let fxShaper = null;
    let fxModOsc = null;
    let fxModGain = null;
    let fxNoiseSource = null;
    let fxNoiseGain = null;

    function makeDistortionCurve(amount) {{
      const samples = 44100;
      const curve = new Float32Array(samples);
      const deg = Math.PI / 180;
      for (let i = 0; i < samples; ++i) {{
        const x = (i * 2) / samples - 1;
        curve[i] = ((3 + amount) * x * 20 * deg) / (Math.PI + amount * Math.abs(x));
      }}
      return curve;
    }}

    function createStaticNoiseBuffer(ctx) {{
      const length = ctx.sampleRate * 2;
      const buffer = ctx.createBuffer(1, length, ctx.sampleRate);
      const data = buffer.getChannelData(0);
      for (let i = 0; i < length; i++) {{
        data[i] = Math.random() * 2 - 1;
      }}
      return buffer;
    }}

    function applyVoiceFxNodes() {{
      if (!fxAudioCtx || !fxHighpass || !fxLowpass || !fxPeaking || !fxShaper || !fxModGain) return;
      const now = fxAudioCtx.currentTime;
      fxShaper.curve = null;
      fxModGain.gain.setTargetAtTime(0, now, 0.03);
      if (fxNoiseGain) fxNoiseGain.gain.setTargetAtTime(0, now, 0.04);

      if (voiceFxPreset === "military_radio") {{
        fxHighpass.frequency.setTargetAtTime(420, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(2650, now, 0.04);
        fxPeaking.type = "bandpass";
        fxPeaking.frequency.setTargetAtTime(1450, now, 0.04);
        fxPeaking.gain.setTargetAtTime(6.5, now, 0.04);
        fxShaper.curve = makeDistortionCurve(42);
        if (fxNoiseGain) fxNoiseGain.gain.setTargetAtTime(0.045, now, 0.05);
      }} else if (voiceFxPreset === "deep_command") {{
        fxHighpass.frequency.setTargetAtTime(55, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(2100, now, 0.04);
        fxPeaking.type = "lowshelf";
        fxPeaking.frequency.setTargetAtTime(190, now, 0.04);
        fxPeaking.gain.setTargetAtTime(9.5, now, 0.04);
        fxShaper.curve = makeDistortionCurve(14);
      }} else if (voiceFxPreset === "military_voice") {{
        fxHighpass.frequency.setTargetAtTime(280, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(3600, now, 0.04);
        fxPeaking.type = "peaking";
        fxPeaking.frequency.setTargetAtTime(1850, now, 0.04);
        fxPeaking.gain.setTargetAtTime(5.0, now, 0.04);
        fxShaper.curve = makeDistortionCurve(10);
        if (fxNoiseGain) fxNoiseGain.gain.setTargetAtTime(0.012, now, 0.05);
      }} else if (voiceFxPreset === "deep") {{
        fxHighpass.frequency.setTargetAtTime(65, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(2400, now, 0.04);
        fxPeaking.type = "lowshelf";
        fxPeaking.frequency.setTargetAtTime(220, now, 0.04);
        fxPeaking.gain.setTargetAtTime(7, now, 0.04);
      }} else if (voiceFxPreset === "warm") {{
        fxHighpass.frequency.setTargetAtTime(180, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(3400, now, 0.04);
        fxPeaking.type = "peaking";
        fxPeaking.frequency.setTargetAtTime(900, now, 0.04);
        fxPeaking.gain.setTargetAtTime(3.5, now, 0.04);
      }} else if (voiceFxPreset === "bright") {{
        fxHighpass.frequency.setTargetAtTime(240, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(7800, now, 0.04);
        fxPeaking.type = "highshelf";
        fxPeaking.frequency.setTargetAtTime(2600, now, 0.04);
        fxPeaking.gain.setTargetAtTime(6, now, 0.04);
      }} else if (voiceFxPreset === "robot") {{
        fxHighpass.frequency.setTargetAtTime(300, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(3200, now, 0.04);
        fxPeaking.type = "bandpass";
        fxPeaking.frequency.setTargetAtTime(1200, now, 0.04);
        fxPeaking.gain.setTargetAtTime(2, now, 0.04);
        fxShaper.curve = makeDistortionCurve(28);
        fxModGain.gain.setTargetAtTime(0.35, now, 0.04);
      }} else {{
        fxHighpass.frequency.setTargetAtTime(20, now, 0.04);
        fxLowpass.frequency.setTargetAtTime(20000, now, 0.04);
        fxPeaking.type = "peaking";
        fxPeaking.frequency.setTargetAtTime(1000, now, 0.04);
        fxPeaking.gain.setTargetAtTime(0, now, 0.04);
      }}
    }}

    function setVoiceFx(preset) {{
      voiceFxPreset = preset;
      document.querySelectorAll(".fx-btn").forEach((btn) => {{
        const active = btn.getAttribute("data-fx") === preset;
        btn.className = active
          ? "fx-btn px-3 py-1.5 rounded-full bg-emerald-500 text-slate-950 text-xs font-semibold"
          : "fx-btn px-3 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium";
      }});
      applyVoiceFxNodes();
    }}

    async function getProcessedMicStream() {{
      cleanupVoiceFx();
      const raw = await navigator.mediaDevices.getUserMedia({{
        audio: {{ echoCancellation: true, noiseSuppression: true, autoGainControl: true }},
        video: false,
      }});
      fxRawStream = raw;
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return raw;

      const ctx = new AudioCtx();
      fxAudioCtx = ctx;
      const source = ctx.createMediaStreamSource(raw);
      fxHighpass = ctx.createBiquadFilter();
      fxHighpass.type = "highpass";
      fxPeaking = ctx.createBiquadFilter();
      fxLowpass = ctx.createBiquadFilter();
      fxLowpass.type = "lowpass";
      fxShaper = ctx.createWaveShaper();

      // Ring-modulator carrier for Synth/Robot FX
      fxModOsc = ctx.createOscillator();
      fxModOsc.type = "sawtooth";
      fxModOsc.frequency.value = 55;
      fxModGain = ctx.createGain();
      fxModGain.gain.value = 0;

      const modTarget = ctx.createGain();
      modTarget.gain.value = 1;
      fxModOsc.connect(fxModGain);
      fxModGain.connect(modTarget.gain);
      fxModOsc.start();

      // Subtle tactical radio static bed
      fxNoiseSource = ctx.createBufferSource();
      fxNoiseSource.buffer = createStaticNoiseBuffer(ctx);
      fxNoiseSource.loop = true;
      const noiseFilter = ctx.createBiquadFilter();
      noiseFilter.type = "bandpass";
      noiseFilter.frequency.value = 1700;
      fxNoiseGain = ctx.createGain();
      fxNoiseGain.gain.value = 0;
      fxNoiseSource.connect(noiseFilter);
      noiseFilter.connect(fxNoiseGain);
      fxNoiseSource.start();

      fxDest = ctx.createMediaStreamDestination();
      source.connect(fxHighpass);
      fxHighpass.connect(fxPeaking);
      fxPeaking.connect(fxLowpass);
      fxLowpass.connect(fxShaper);
      fxShaper.connect(modTarget);
      modTarget.connect(fxDest);
      fxNoiseGain.connect(fxDest);
      applyVoiceFxNodes();

      return fxDest.stream;
    }}

    function replaceOutboundSenderTrack(stream) {{
      const pc = activeWebRTCCall && (activeWebRTCCall.peerConnection || activeWebRTCCall._peerConnection);
      const track = stream && stream.getAudioTracks && stream.getAudioTracks()[0];
      if (!pc || !track || !pc.getSenders) return;
      const sender = pc.getSenders().find((s) => s.track && s.track.kind === "audio");
      if (sender && sender.replaceTrack) {{
        sender.replaceTrack(track).catch((e) => console.warn("[VoiceFX] replaceTrack failed:", e));
      }}
    }}

    function cleanupVoiceFx() {{
      try {{ if (fxModOsc) fxModOsc.stop(); }} catch (e) {{}}
      try {{ if (fxNoiseSource) fxNoiseSource.stop(); }} catch (e) {{}}
      try {{ if (fxRawStream) fxRawStream.getTracks().forEach((t) => t.stop()); }} catch (e) {{}}
      try {{ if (fxAudioCtx) fxAudioCtx.close(); }} catch (e) {{}}
      fxModOsc = null;
      fxNoiseSource = null;
      fxRawStream = null;
      fxAudioCtx = null;
      fxDest = null;
    }}

    async function apiFetch(url, options = {{}}) {{
      const headers = Object.assign({{}}, options.headers || {{}});
      if (authToken) headers["Authorization"] = "Bearer " + authToken;
      const res = await fetch(url, Object.assign({{}}, options, {{ headers }}));
      if (res.status === 401) {{
        authToken = "";
        localStorage.removeItem("vn_auth_token");
        document.getElementById("lockScreen").classList.remove("hidden");
      }}
      return res;
    }}

    function pinTap(digit) {{
      const inp = document.getElementById("pinInput");
      if (!inp) return;
      inp.value = (inp.value || "") + String(digit);
      const err = document.getElementById("pinError");
      if (err) err.classList.add("hidden");
    }}

    function pinClear() {{
      const inp = document.getElementById("pinInput");
      if (inp) inp.value = "";
      const err = document.getElementById("pinError");
      if (err) err.classList.add("hidden");
    }}

    function pinBackspace() {{
      const inp = document.getElementById("pinInput");
      if (!inp) return;
      inp.value = (inp.value || "").slice(0, -1);
    }}

    function dialTap(digit) {{
      const inp = document.getElementById("dialInput");
      if (!inp) return;
      inp.value = (inp.value || "") + String(digit);
    }}

    function dialBackspace() {{
      const inp = document.getElementById("dialInput");
      if (!inp) return;
      inp.value = (inp.value || "").slice(0, -1);
    }}

    function switchTab(tab) {{
      ["dialer", "messages", "settings"].forEach((id) => {{
        const view = document.getElementById("view-" + id);
        if (view) view.classList.toggle("hidden", id !== tab);
        const btn = document.getElementById("tab-" + id);
        if (!btn) return;
        if (id === tab) {{
          btn.className = "px-3 py-1.5 rounded-xl bg-sky-500 text-white text-xs font-semibold";
        }} else {{
          btn.className = "px-3 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium";
        }}
      }});
    }}

    function lockApp() {{
      authToken = "";
      localStorage.removeItem("vn_auth_token");
      const ls = document.getElementById("lockScreen");
      if (ls) ls.classList.remove("hidden");
    }}

    async function initAfterUnlock() {{
      await Promise.all([
        initWebRTC(),
        loadSettings(),
        loadContacts(),
        pollAllAlerts(),
      ]);
    }}
    function updateSmsCounter() {{
      const el = document.getElementById("smsCounter");
      const subj = (document.getElementById("smsSubject")?.value || "").trim();
      const body = (document.getElementById("smsBody")?.value || "").trim();
      if (!el) return;
      const full = subj ? `[${{subj}}] ${{body}}` : body;
      const len = full.length;
      const hasUnicode = /[^\x00-\x7F]/.test(full);
      const perPart = hasUnicode ? 67 : 153;
      const parts = len === 0 ? 0 : Math.ceil(len / perPart);
      el.textContent = `${{len}} chars • ${{parts}}/10 SMS parts${{hasUnicode ? " (Unicode)" : ""}}`;
      el.className = parts > 10 ? "text-[11px] text-rose-400 font-semibold" : "text-[11px] text-slate-400";
    }}

    function selectContact(phone) {{
      const smsTo = document.getElementById("smsTo");
      const dialInput = document.getElementById("dialInput");
      if (smsTo) smsTo.value = phone;
      if (dialInput) dialInput.value = phone;
    }}

    async function loadContacts() {{
      const box = document.getElementById("contactsList");
      if (!box) return;
      try {{
        const res = await apiFetch("/api/contacts");
        if (!res.ok) return;
        const data = await res.json();
        const contacts = data.contacts || [];
        box.innerHTML = contacts.length
          ? contacts.map((c) => `<div class="flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-slate-950/70 border border-blue-400/25"><button type="button" onclick="selectContact('${{String(c.phone).replace(/'/g, "")}}')" class="text-sky-200 hover:text-white font-medium">${{c.name}} (${{c.phone}})</button><button type="button" onclick="removeContact('${{c.id}}')" class="text-rose-400 hover:text-rose-300 font-bold ml-1">×</button></div>`).join("")
          : "No contacts saved yet.";
      }} catch (e) {{}}
    }}

    async function saveContact() {{
      const name = document.getElementById("contactName").value.trim();
      const phone = document.getElementById("contactPhone").value.trim();
      if (!name || !phone) return;
      const res = await apiFetch("/api/contacts", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ name, phone }}),
      }});
      if (res.ok) {{
        document.getElementById("contactName").value = "";
        document.getElementById("contactPhone").value = "";
        await loadContacts();
      }}
    }}

    async function removeContact(id) {{
      await apiFetch("/api/contacts/" + id, {{ method: "DELETE" }});
      await loadContacts();
    }}

    async function initWebRTC() {{
      if (webrtcInitDone) return;
      webrtcInitDone = true;
      const badge = document.getElementById("webrtcBadge");
      try {{
        const res = await apiFetch("/api/telnyx/webrtc-token");
        if (!res.ok) {{
          badge.textContent = "Bridge mode (no WebRTC token)";
          badge.className = "text-[11px] text-amber-300 truncate";
          return;
        }}
        const data = await res.json();
        if (window.__telnyxSdkReady) await window.__telnyxSdkReady;
        const RTC = (window.TelnyxWebRTC && window.TelnyxWebRTC.TelnyxRTC) || window.TelnyxRTC;
        if (!data.token || !RTC) {{
          badge.textContent = "Bridge mode (SDK missing)";
          return;
        }}
        telnyxClient = new RTC({{
          login_token: data.token,
          host: "wss://rtc.telnyx.com",
        }});
        telnyxClient.remoteElement = "remoteAudio";
        telnyxClient.on("telnyx.ready", () => {{
          webrtcReady = true;
          badge.textContent = "WebRTC Ready (laptop audio)";
          badge.className = "text-[11px] text-emerald-400 truncate";
        }});
        telnyxClient.on("telnyx.error", (err) => {{
          console.warn("[WebRTC] Error:", err);
          if (!webrtcReady) {{
            badge.textContent = "Bridge mode (WebRTC socket blocked)";
            badge.className = "text-[11px] text-amber-300 truncate";
          }}
        }});
        telnyxClient.on("telnyx.notification", (notif) => {{
          if (notif.type === "callUpdate" && notif.call) {{
            activeWebRTCCall = notif.call;
            if (notif.call.state === "ringing" && notif.call.direction === "inbound") {{
              startRingingUI(notif.call.options.remoteCallerNumber || "Incoming", "", false, false);
              document.getElementById("answerBtn").classList.remove("hidden");
            }} else if (notif.call.state === "active") {{
              stopRingTone();
              document.getElementById("answerBtn").classList.add("hidden");
              document.getElementById("callBadge").textContent = "Connected";
              document.getElementById("callStatus").textContent = "Live two-way laptop audio";
              startConnectedTimer();
            }} else if (notif.call.state === "destroy" || notif.call.state === "hangup") {{
              closeCallModal();
            }}
          }}
        }});
        telnyxClient.connect();
      }} catch (e) {{
        console.warn("[WebRTC] Init failed:", e);
        badge.textContent = "Bridge mode (no WebRTC token)";
      }}
    }}

    function playRingTonePulse() {{
      try {{
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "sine";
        osc.frequency.value = 440;
        gain.gain.value = 0.08;
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        setTimeout(() => {{ osc.stop(); ctx.close(); }}, 500);
      }} catch (e) {{}}
    }}

    function stopRingTone() {{
      if (ringInterval) {{ clearInterval(ringInterval); ringInterval = null; }}
    }}

    function startConnectedTimer() {{
      if (callTimerInterval) return;
      callSeconds = 0;
      callTimerInterval = setInterval(() => {{
        callSeconds++;
        const m = String(Math.floor(callSeconds / 60)).padStart(2, "0");
        const s = String(callSeconds % 60).padStart(2, "0");
        document.getElementById("callTimer").textContent = `${{m}}:${{s}}`;
      }}, 1000);
    }}

    function startRingingUI(num, callSid, liveMode, skipRing) {{
      document.getElementById("callNumber").textContent = num;
      document.getElementById("callModal").classList.remove("hidden");
      document.getElementById("callBadge").textContent = skipRing ? "Connected" : "Calling...";
      document.getElementById("callStatus").textContent = liveMode ? "Live WebRTC audio" : "Waiting for Telnyx call.answered webhook...";
      if (callSid) activeCallControlId = callSid;
      stopRingTone();
      if (skipRing) {{
        startConnectedTimer();
      }} else {{
        playRingTonePulse();
        ringInterval = setInterval(playRingTonePulse, 3000);
      }}
    }}

    function closeCallModal() {{
      stopRingTone();
      cleanupVoiceFx();
      if (callTimerInterval) {{ clearInterval(callTimerInterval); callTimerInterval = null; }}
      activeWebRTCCall = null;
      activeCallControlId = "";
      document.getElementById("callModal").classList.add("hidden");
      document.getElementById("answerBtn").classList.add("hidden");
      document.getElementById("callTimer").textContent = "00:00";
    }}

    async function placeCall() {{
      const num = document.getElementById("dialInput").value.trim();
      if (!num) return;
      if (webrtcReady && telnyxClient) {{
        startRingingUI(num, "", true, false);
        let customStream = null;
        try {{
          customStream = await getProcessedMicStream();
        }} catch (e) {{
          console.warn("[VoiceFX] Falling back to default mic:", e);
        }}
        activeWebRTCCall = telnyxClient.newCall({{
          destinationNumber: num,
          callerNumber: "{TELNYX_FROM_NUMBER}",
          audio: customStream || true,
          video: false,
        }});
        if (customStream) setTimeout(() => replaceOutboundSenderTrack(customStream), 600);
        return;
      }}
      const res = await apiFetch("/api/calls/outbound", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ to: num }}),
      }});
      if (!res.ok) {{
        const err = await res.json().catch(() => ({{}}));
        document.getElementById("callStatus").textContent = err.detail || "Call failed";
        return;
      }}
      const data = await res.json();
      startRingingUI(num, (data.call && data.call.call_control_id) || "", false, false);
    }}

    async function answerIncomingCall() {{
      stopRingTone();
      document.getElementById("answerBtn").classList.add("hidden");
      if (activeWebRTCCall) {{
        let customStream = null;
        try {{
          customStream = await getProcessedMicStream();
        }} catch (e) {{
          console.warn("[VoiceFX] Falling back to default mic:", e);
        }}
        activeWebRTCCall.answer({{ audio: customStream || true }});
        if (customStream) setTimeout(() => replaceOutboundSenderTrack(customStream), 600);
        startRingingUI(document.getElementById("callNumber").textContent, "", true, true);
        return;
      }}
      if (activeCallControlId) {{
        await apiFetch("/api/calls/answer", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ call_control_id: activeCallControlId }}),
        }});
      }}
      startRingingUI(document.getElementById("callNumber").textContent, activeCallControlId, false, true);
    }}

    async function hangupActiveCall() {{
      stopRingTone();
      if (activeWebRTCCall) {{ try {{ activeWebRTCCall.hangup(); }} catch (e) {{}} }}
      if (activeCallControlId) {{
        await apiFetch("/api/calls/hangup", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ call_control_id: activeCallControlId }}),
        }});
      }}
      closeCallModal();
    }}

    async function loadSettings() {{
      const res = await apiFetch("/api/settings");
      if (!res.ok) return;
      const s = await res.json();
      document.getElementById("setDnd").checked = Boolean(s.dnd);
      document.getElementById("setForward").value = s.forward_to || "";
      document.getElementById("setAutoReply").value = s.auto_reply || "";
    }}

    async function saveSettings() {{
      const fb = document.getElementById("settingsFeedback");
      fb.textContent = "Saving...";
      const res = await apiFetch("/api/settings", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          dnd: document.getElementById("setDnd").checked,
          forward_to: document.getElementById("setForward").value,
          auto_reply: document.getElementById("setAutoReply").value,
          new_pin: document.getElementById("setNewPin").value || null,
        }}),
      }});
      if (res.ok) {{
        fb.textContent = "Settings saved!";
        fb.className = "text-xs text-emerald-400";
        document.getElementById("setNewPin").value = "";
      }} else {{
        fb.textContent = "Failed to save settings.";
        fb.className = "text-xs text-rose-400";
      }}
    }}

    async function sendSms() {{
      const to = document.getElementById("smsTo").value.trim();
      const subject = document.getElementById("smsSubject").value.trim();
      const body = document.getElementById("smsBody").value.trim();
      const fb = document.getElementById("smsFeedback");
      if (!to || !body) {{ fb.textContent = "Enter number & message."; fb.className = "text-xs text-rose-400"; return; }}
      fb.textContent = "Sending...";
      const res = await apiFetch("/api/messages/send", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ to, subject, body }}),
      }});
      if (res.ok) {{
        fb.textContent = "Message sent!";
        fb.className = "text-xs text-emerald-400";
        document.getElementById("smsSubject").value = "";
        document.getElementById("smsBody").value = "";
        updateSmsCounter();
        await pollAllAlerts();
      }} else {{
        const err = await res.json().catch(() => ({{}}));
        fb.textContent = err.detail || "Send failed";
        fb.className = "text-xs text-rose-400";
      }}
    }}

    async function clearCallLogs() {{
      await apiFetch("/api/calls", {{ method: "DELETE" }});
      await pollAllAlerts();
    }}

    async function pollAllAlerts() {{
      if (!authToken) return;
      try {{
        const [mRes, cRes] = await Promise.all([apiFetch("/api/messages"), apiFetch("/api/calls")]);
        if (mRes.ok) {{
          const mData = await mRes.json();
          const msgs = (mData.messages || []).slice().reverse();
          document.getElementById("messagesList").innerHTML = msgs.length
            ? msgs.map((m) => `<div class="p-3 rounded-xl bg-slate-950/60 border border-white/10"><div class="flex justify-between text-[10px] text-slate-400 mb-1"><span>${{m.direction === 'inbound' ? 'FROM ' + m.from : 'TO ' + m.to}}</span><span>${{m.direction.toUpperCase()}}</span></div>${{m.subject ? `<div class="text-[11px] font-semibold text-sky-300 mb-0.5">Subject: ${{m.subject}}</div>` : ''}}<div class="text-slate-100">${{m.body}}</div></div>`).join("")
            : "No messages yet.";
        }}
        if (cRes.ok) {{
          const cData = await cRes.json();
          const calls = (cData.calls || []).slice().reverse();
          document.getElementById("callsList").innerHTML = calls.length
            ? calls.map((c) => `<div class="p-3 rounded-xl bg-slate-950/60 border border-white/10 flex justify-between"><span>${{c.direction === 'inbound' ? 'FROM ' + c.from : 'TO ' + c.to}}</span><span class="text-sky-300 uppercase">${{c.status}}</span></div>`).join("")
            : "No calls yet.";
        }}
      }} catch (e) {{}}
    }}

    if (authToken) {{
      document.getElementById("lockScreen").classList.add("hidden");
      initAfterUnlock();
    }}
    setInterval(pollAllAlerts, 4000);
  </script>
</body>
</html>"""
    return HTMLResponse(content=html)


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)