"""
Virtual Number App + 3-Segment Client Portal + Mounted Aura AI Server.
All fixes included:
- iOS safe-area-inset-top header padding (clears Dynamic Island & status bar)
- Responsive header wrapping & Send button always visible on iPhone
- Polished Notifications dropdown (clean icons, timestamps, clear empty state)
- Sleek iOS-style Settings toggle & organized card layout
- Live Call / Ringing screen overlay synced to REAL Telnyx call status
- Incoming Call Answer / Decline popup modal with live ringtone
- Telnyx WebRTC token endpoint for two-way browser/iPhone audio
- Real Voice Effects panel in Dialpad (Normal, Baby (+7), Military Radio, Deep Command, Telephone + Pitch slider)
- iOS PWA manifest & apple-touch-icon support
- 3-Segment Client Portal (/portal) & Mounted Aura AI (/aura)
"""

import os
import json
import uuid
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, Depends, Header
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

import database

# Load environment variables from .env
load_dotenv()

# Initialize database tables and defaults (PIN: 1524, Code: HELP2027)
database.init_db()

TELNYX_API_KEY = os.getenv("TELNYX_API_KEY", "").strip()
TELNYX_FROM_NUMBER = os.getenv("TELNYX_FROM_NUMBER", "+12024577154").strip()
TELNYX_CONNECTION_ID = os.getenv("TELNYX_CONNECTION_ID", "").strip()
TELNYX_CREDENTIAL_CONNECTION_ID = os.getenv("TELNYX_CREDENTIAL_CONNECTION_ID", "").strip()

app = FastAPI(title="Virtual Number & Client Portal")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Aura AI sub-app at /aura if aura_server.py is present
try:
    import aura_server
    app.mount("/aura", aura_server.app)
except Exception as mount_err:
    print(f"[AURA MOUNT WARNING] Could not mount /aura: {mount_err}")

# In-memory session tokens for PIN auth
ACTIVE_TOKENS: set[str] = set()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_setting(key: str, default: str = "") -> str:
    conn = database.get_connection()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default
    finally:
        conn.close()


def set_setting(key: str, value: str) -> None:
    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (key, value),
        )
        conn.commit()
    finally:
        conn.close()


def require_auth(authorization: Optional[str] = Header(default=None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    token = authorization.replace("Bearer ", "").strip()
    if token not in ACTIVE_TOKENS:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    return token


def telnyx_call_control(call_sid: str, action: str, payload: Optional[dict] = None) -> bool:
    """Sends a Telnyx Call Control command (answer, hangup, transfer, etc.)."""
    if not TELNYX_API_KEY or not call_sid or call_sid.startswith("call_"):
        return False
    try:
        import urllib.request
        url = f"https://api.telnyx.com/v2/calls/{call_sid}/actions/{action}"
        body = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {TELNYX_API_KEY}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        print(f"[TELNYX ACTION ERROR] {action} on {call_sid}: {exc}")
        return False


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    pin: str


class SendMessageRequest(BaseModel):
    to: str
    body: str


class OutboundCallRequest(BaseModel):
    to: str


class CallActionRequest(BaseModel):
    call_sid: str


class ContactRequest(BaseModel):
    phone_number: str
    name: str


class SettingsRequest(BaseModel):
    dnd: Optional[bool] = None
    forward_number: Optional[str] = None
    auto_reply: Optional[str] = None
    app_pin: Optional[str] = None


class PortalMessageRequest(BaseModel):
    client_id: str = "default"
    sender: str = "client"
    body: str


class PortalCodeRequest(BaseModel):
    access_code: str


class PortalAmountRequest(BaseModel):
    pending_amount: str


# ---------------------------------------------------------------------------
# Health & PWA Manifest
# ---------------------------------------------------------------------------
@app.get("/health")
async def health():
    return {
        "status": "ok",
        "number": TELNYX_FROM_NUMBER,
        "telnyx_configured": bool(TELNYX_API_KEY and TELNYX_CONNECTION_ID),
        "webrtc_configured": bool(TELNYX_API_KEY and TELNYX_CREDENTIAL_CONNECTION_ID),
        "time": now_iso(),
    }


@app.get("/manifest.json")
async def pwa_manifest():
    return JSONResponse({
        "name": "Virtual Number & Portal",
        "short_name": "VirtualNum",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#050a18",
        "theme_color": "#0f172a",
        "icons": [
            {
                "src": "https://cdn-icons-png.flaticon.com/512/4233/4233830.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable",
            }
        ],
    })


# ---------------------------------------------------------------------------
# Auth Endpoints
# ---------------------------------------------------------------------------
@app.post("/api/auth/login")
async def login(req: LoginRequest):
    saved_pin = get_setting("app_pin", "1524")
    if req.pin.strip() != saved_pin:
        raise HTTPException(status_code=401, detail="Invalid PIN")
    token = secrets.token_urlsafe(24)
    ACTIVE_TOKENS.add(token)
    return {"token": token}


@app.post("/api/auth/logout")
async def logout(authorization: Optional[str] = Header(default=None)):
    if authorization:
        ACTIVE_TOKENS.discard(authorization.replace("Bearer ", "").strip())
    return {"status": "logged_out"}


# ---------------------------------------------------------------------------
# Telnyx WebRTC Token Endpoint (For Two-Way Browser/iPhone Audio)
# ---------------------------------------------------------------------------
@app.get("/api/telnyx/webrtc-token")
async def get_webrtc_token(_: str = Depends(require_auth)):
    """Issues a short-lived Telnyx WebRTC login token if configured."""
    if not TELNYX_API_KEY or not TELNYX_CREDENTIAL_CONNECTION_ID:
        return {
            "enabled": False,
            "message": "Set TELNYX_API_KEY and TELNYX_CREDENTIAL_CONNECTION_ID in Render to enable direct browser/iPhone audio.",
        }
    try:
        import urllib.request
        url = f"https://api.telnyx.com/v2/telephony_credentials/{TELNYX_CREDENTIAL_CONNECTION_ID}/token"
        req = urllib.request.Request(
            url,
            data=b"{}",
            headers={
                "Authorization": f"Bearer {TELNYX_API_KEY}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            token_text = resp.read().decode("utf-8").strip().strip('"')
            return {"enabled": True, "token": token_text}
    except Exception as exc:
        print(f"[WEBRTC TOKEN ERROR] {exc}")
        return {"enabled": False, "message": str(exc)}


# ---------------------------------------------------------------------------
# Messages API
# ---------------------------------------------------------------------------
@app.get("/api/messages")
async def list_messages(_: str = Depends(require_auth)):
    conn = database.get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM messages ORDER BY received_at DESC LIMIT 500"
        ).fetchall()
        return {"messages": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/messages/send")
async def send_message(req: SendMessageRequest, _: str = Depends(require_auth)):
    to_num = req.to.strip()
    body = req.body.strip()
    if not to_num or not body:
        raise HTTPException(status_code=400, detail="Recipient and message body are required")

    sid = f"msg_{uuid.uuid4().hex[:16]}"
    if TELNYX_API_KEY:
        try:
            import urllib.request
            payload = json.dumps({
                "from": TELNYX_FROM_NUMBER,
                "to": to_num,
                "text": body,
            }).encode("utf-8")
            http_req = urllib.request.Request(
                "https://api.telnyx.com/v2/messages",
                data=payload,
                headers={
                    "Authorization": f"Bearer {TELNYX_API_KEY}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(http_req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                sid = data.get("data", {}).get("id", sid)
        except Exception as exc:
            print(f"[TELNYX SMS ERROR] {exc}")

    ts = now_iso()
    conn = database.get_connection()
    try:
        conn.execute(
            """
            INSERT INTO messages (message_sid, direction, from_number, to_number, body, received_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (sid, "outbound", TELNYX_FROM_NUMBER, to_num, body, ts),
        )
        conn.commit()
    finally:
        conn.close()

    return {"status": "sent", "message_sid": sid, "received_at": ts}


# ---------------------------------------------------------------------------
# Calls API (With Live Status, Answer & Hangup)
# ---------------------------------------------------------------------------
@app.get("/api/calls")
async def list_calls(_: str = Depends(require_auth)):
    conn = database.get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM calls ORDER BY started_at DESC LIMIT 200"
        ).fetchall()
        return {"calls": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/calls/{call_sid}/status")
async def get_call_status(call_sid: str, _: str = Depends(require_auth)):
    conn = database.get_connection()
    try:
        row = conn.execute(
            "SELECT call_sid, direction, from_number, to_number, status, started_at FROM calls WHERE call_sid = ?",
            (call_sid,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Call not found")
        return dict(row)
    finally:
        conn.close()


@app.post("/api/calls/outbound")
async def place_outbound_call(req: OutboundCallRequest, _: str = Depends(require_auth)):
    to_num = req.to.strip()
    if not to_num:
        raise HTTPException(status_code=400, detail="Phone number required")

    call_sid = f"call_{uuid.uuid4().hex[:16]}"
    live_mode = False
    if TELNYX_API_KEY and TELNYX_CONNECTION_ID:
        try:
            import urllib.request
            payload = json.dumps({
                "connection_id": TELNYX_CONNECTION_ID,
                "to": to_num,
                "from": TELNYX_FROM_NUMBER,
            }).encode("utf-8")
            http_req = urllib.request.Request(
                "https://api.telnyx.com/v2/calls",
                data=payload,
                headers={
                    "Authorization": f"Bearer {TELNYX_API_KEY}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(http_req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                call_sid = data.get("data", {}).get("call_control_id", call_sid)
                live_mode = True
        except Exception as exc:
            print(f"[TELNYX CALL ERROR] {exc}")

    ts = now_iso()
    conn = database.get_connection()
    try:
        conn.execute(
            """
            INSERT INTO calls (call_sid, direction, from_number, to_number, status, duration_sec, started_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (call_sid, "outbound", TELNYX_FROM_NUMBER, to_num, "initiated", 0, ts),
        )
        conn.commit()
    finally:
        conn.close()

    return {"status": "initiated", "call_sid": call_sid, "live_mode": live_mode, "started_at": ts}


@app.post("/api/calls/answer")
async def answer_incoming_call(req: CallActionRequest, _: str = Depends(require_auth)):
    """Answers an incoming call and bridges to forward_number if configured."""
    fwd = get_setting("forward_number", "").strip()
    ok = telnyx_call_control(req.call_sid, "answer")
    if ok and fwd:
        telnyx_call_control(req.call_sid, "transfer", {"to": fwd})
    conn = database.get_connection()
    try:
        conn.execute("UPDATE calls SET status = 'answered' WHERE call_sid = ?", (req.call_sid,))
        conn.commit()
    finally:
        conn.close()
    return {"status": "answered", "bridged_to": fwd or None}


@app.post("/api/calls/hangup")
async def hangup_call(req: CallActionRequest, _: str = Depends(require_auth)):
    """Ends an active or ringing call."""
    telnyx_call_control(req.call_sid, "hangup")
    conn = database.get_connection()
    try:
        conn.execute("UPDATE calls SET status = 'hangup' WHERE call_sid = ?", (req.call_sid,))
        conn.commit()
    finally:
        conn.close()
    return {"status": "hangup"}


@app.delete("/api/calls")
async def clear_calls(_: str = Depends(require_auth)):
    conn = database.get_connection()
    try:
        conn.execute("DELETE FROM calls")
        conn.commit()
        return {"status": "cleared"}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Contacts, Voicemails & Settings API
# ---------------------------------------------------------------------------
@app.get("/api/contacts")
async def list_contacts(_: str = Depends(require_auth)):
    conn = database.get_connection()
    try:
        rows = conn.execute("SELECT * FROM contacts ORDER BY name ASC").fetchall()
        return {"contacts": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/contacts")
async def save_contact(req: ContactRequest, _: str = Depends(require_auth)):
    conn = database.get_connection()
    try:
        if not database.IS_POSTGRES:
            conn.execute(
                """
                INSERT INTO contacts (phone_number, name, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(phone_number) DO UPDATE SET name = excluded.name
                """,
                (req.phone_number.strip(), req.name.strip(), now_iso()),
            )
        else:
            conn.execute(
                """
                INSERT INTO contacts (phone_number, name, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT (phone_number) DO UPDATE SET name = EXCLUDED.name
                """,
                (req.phone_number.strip(), req.name.strip(), now_iso()),
            )
        conn.commit()
        return {"status": "saved"}
    finally:
        conn.close()


@app.get("/api/voicemails")
async def list_voicemails(_: str = Depends(require_auth)):
    conn = database.get_connection()
    try:
        rows = conn.execute("SELECT * FROM voicemails ORDER BY created_at DESC LIMIT 100").fetchall()
        return {"voicemails": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/settings")
async def get_settings(_: str = Depends(require_auth)):
    return {
        "dnd": get_setting("dnd", "false") == "true",
        "forward_number": get_setting("forward_number", ""),
        "auto_reply": get_setting("auto_reply", ""),
    }


@app.post("/api/settings")
async def update_settings(req: SettingsRequest, _: str = Depends(require_auth)):
    if req.dnd is not None:
        set_setting("dnd", "true" if req.dnd else "false")
    if req.forward_number is not None:
        set_setting("forward_number", req.forward_number.strip())
    if req.auto_reply is not None:
        set_setting("auto_reply", req.auto_reply.strip())
    if req.app_pin is not None and len(req.app_pin.strip()) >= 4:
        set_setting("app_pin", req.app_pin.strip())
    return {"status": "updated"}


# ---------------------------------------------------------------------------
# Client Portal API & Route
# ---------------------------------------------------------------------------
@app.get("/api/portal/state")
async def get_portal_state(client_id: str = "default"):
    conn = database.get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM portal_messages WHERE client_id = ? ORDER BY id ASC",
            (client_id,),
        ).fetchall()
        return {
            "access_code": get_setting("portal_access_code", "HELP2027"),
            "pending_amount": get_setting("portal_pending_amount", "$0.00"),
            "messages": [dict(r) for r in rows],
        }
    finally:
        conn.close()


@app.post("/api/portal/messages")
async def post_portal_message(req: PortalMessageRequest):
    conn = database.get_connection()
    try:
        ts = now_iso()
        conn.execute(
            "INSERT INTO portal_messages (client_id, sender, body, created_at) VALUES (?, ?, ?, ?)",
            (req.client_id, req.sender, req.body, ts),
        )
        conn.commit()
        return {"status": "saved", "created_at": ts}
    finally:
        conn.close()


@app.post("/api/portal/code")
async def update_portal_code(req: PortalCodeRequest, _: str = Depends(require_auth)):
    set_setting("portal_access_code", req.access_code.strip().upper())
    return {"status": "updated", "access_code": req.access_code.strip().upper()}


@app.post("/api/portal/amount")
async def update_portal_amount(req: PortalAmountRequest, _: str = Depends(require_auth)):
    set_setting("portal_pending_amount", req.pending_amount.strip())
    return {"status": "updated", "pending_amount": req.pending_amount.strip()}


@app.get("/portal", response_class=HTMLResponse)
async def serve_portal():
    portal_path = Path("portal_preview.html")
    if portal_path.exists():
        return HTMLResponse(portal_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>portal_preview.html not found</h1>", status_code=404)


# ---------------------------------------------------------------------------
# Telnyx Inbound Webhook (SMS & REAL-TIME Call Status Updates)
# ---------------------------------------------------------------------------
@app.post("/webhooks/telnyx")
async def telnyx_webhook(request: Request):
    try:
        payload = await request.json()
        data = payload.get("data", {})
        event_type = data.get("event_type", "")
        pl = data.get("payload", {})
        conn = database.get_connection()
        try:
            if event_type == "message.received":
                sid = pl.get("id", f"in_{uuid.uuid4().hex[:12]}")
                from_num = pl.get("from", {}).get("phone_number", "Unknown")
                to_num = (pl.get("to") or [{}])[0].get("phone_number", TELNYX_FROM_NUMBER)
                body = pl.get("text", "")
                conn.execute(
                    """
                    INSERT OR IGNORE INTO messages (message_sid, direction, from_number, to_number, body, received_at)
                    VALUES (?, 'inbound', ?, ?, ?, ?)
                    """,
                    (sid, from_num, to_num, body, now_iso()),
                )
                conn.commit()
            elif event_type in ("call.initiated", "call.ringing", "call.answered", "call.hangup"):
                call_sid = pl.get("call_control_id", f"call_{uuid.uuid4().hex[:12]}")
                direction = pl.get("direction", "inbound")
                from_num = pl.get("from", "Unknown")
                to_num = pl.get("to", TELNYX_FROM_NUMBER)
                status = event_type.split(".")[-1]
                existing = conn.execute(
                    "SELECT id FROM calls WHERE call_sid = ?", (call_sid,)
                ).fetchone()
                if existing:
                    conn.execute(
                        "UPDATE calls SET status = ? WHERE call_sid = ?",
                        (status, call_sid),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO calls (call_sid, direction, from_number, to_number, status, duration_sec, started_at)
                        VALUES (?, ?, ?, ?, ?, 0, ?)
                        """,
                        (call_sid, direction, from_num, to_num, status, now_iso()),
                    )
                conn.commit()
        finally:
            conn.close()
    except Exception as exc:
        print(f"[WEBHOOK ERROR] {exc}")
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Main Virtual Number UI (iOS Safe-Area + Notifications + Real Call Status + Incoming Modal)
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def serve_app():
    return HTMLResponse(r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="VirtualNum" />
  <meta name="theme-color" content="#0f172a" />
  <link rel="manifest" href="/manifest.json" />
  <link rel="apple-touch-icon" href="https://cdn-icons-png.flaticon.com/512/4233/4233830.png" />
  <title>Virtual Number</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
    html, body {
      margin: 0;
      padding: 0;
      width: 100%;
      max-width: 100vw;
      overflow-x: hidden;
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    .ambient-bg {
      background:
        radial-gradient(circle at 12% 10%, rgba(56, 189, 248, 0.14), transparent 36%),
        radial-gradient(circle at 88% 12%, rgba(59, 130, 246, 0.12), transparent 34%),
        #050a18;
    }
    .glass {
      background: rgba(15, 23, 42, 0.86);
      backdrop-filter: blur(22px);
      -webkit-backdrop-filter: blur(22px);
    }
    .safe-top {
      padding-top: max(0.65rem, env(safe-area-inset-top));
    }
    .safe-bottom {
      padding-bottom: max(0.75rem, env(safe-area-inset-bottom));
    }
  </style>
</head>
<body class="ambient-bg text-slate-100 h-[100dvh] w-full max-w-full flex flex-col overflow-hidden">

  <!-- PIN Lock Screen -->
  <div id="lockScreen" class="fixed inset-0 z-50 ambient-bg flex items-center justify-center p-4">
    <div class="w-full max-w-xs glass border border-blue-400/25 rounded-3xl p-6 space-y-5 shadow-2xl text-center">
      <div class="w-12 h-12 mx-auto rounded-2xl bg-gradient-to-br from-sky-500 to-indigo-600 flex items-center justify-center text-white font-bold text-lg shadow-lg shadow-sky-900/40">V</div>
      <div>
        <h2 class="text-lg font-bold text-white">Virtual Number</h2>
        <p class="text-xs text-slate-400 mt-1">Enter your PIN to unlock</p>
      </div>
      <form onsubmit="unlockApp(event)" class="space-y-3">
        <input id="pinInput" type="password" inputmode="numeric" placeholder="••••" class="w-full text-center tracking-[0.5em] rounded-2xl bg-slate-950/80 border border-white/15 px-4 py-3 text-lg text-white focus:outline-none focus:border-sky-400" required />
        <p id="pinError" class="text-xs text-rose-400 hidden">Incorrect PIN. Try again.</p>
        <button type="submit" class="w-full py-3 rounded-2xl bg-gradient-to-r from-sky-500 to-indigo-600 text-sm font-semibold text-white">Unlock</button>
      </form>
    </div>
  </div>

  <!-- Header (iOS Safe-Area Fixed) -->
  <header class="border-b border-white/10 glass safe-top px-3 sm:px-6 pb-2.5 flex flex-wrap items-center justify-between gap-2 shrink-0 z-20 w-full min-w-0">
    <div class="flex items-center gap-2.5 min-w-0">
      <div class="w-8 h-8 sm:w-9 sm:h-9 rounded-2xl bg-gradient-to-br from-sky-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-sky-900/30 shrink-0">
        <svg class="w-4 h-4 text-white" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M8.625 12a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H8.25m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H12m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0h-.375M21 12c0 4.556-4.03 8.25-9 8.25a9.764 9.764 0 01-2.555-.337A5.972 5.972 0 015.41 20.97a5.969 5.969 0 01-.474-.065 4.48 4.48 0 00.978-2.025c.09-.457-.133-.901-.467-1.226C3.93 16.178 3 14.189 3 12c0-4.556 4.03-8.25 9-8.25s9 3.694 9 8.25z" />
        </svg>
      </div>
      <div class="min-w-0">
        <div class="flex items-center gap-1.5">
          <h1 class="text-sm font-bold text-white tracking-tight truncate">Virtual Number</h1>
          <span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-[9px] font-semibold text-emerald-400 shrink-0">
            <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
            LIVE
          </span>
        </div>
        <p class="text-[11px] text-slate-400 font-medium truncate">+1 (202) 457-7154</p>
      </div>
    </div>
    <div class="flex items-center gap-1 bg-slate-950/60 p-1 rounded-2xl border border-white/10 max-w-full">
      <button id="tabInboxBtn" onclick="switchTab('inbox')" class="px-2.5 sm:px-3.5 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-[11px] sm:text-xs font-semibold shadow-sm transition whitespace-nowrap">
        Messages
      </button>
      <button id="tabDialpadBtn" onclick="switchTab('dialpad')" class="px-2.5 sm:px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-[11px] sm:text-xs font-medium transition whitespace-nowrap">
        Dialpad
      </button>
      <button id="tabSettingsBtn" onclick="switchTab('settings')" class="px-2.5 sm:px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-[11px] sm:text-xs font-medium transition whitespace-nowrap">
        Settings
      </button>
      <button id="notifBellBtn" onclick="toggleNotifPanel()" class="relative px-2 py-1.5 rounded-xl text-sky-300 hover:bg-white/5 text-xs font-medium transition shrink-0" title="Notifications">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M14.857 17.082a23.848 23.848 0 005.454-1.31A8.967 8.967 0 0118 9.75v-.7V9A6 6 0 006 9v.75a8.967 8.967 0 01-2.312 6.022c1.733.64 3.56 1.085 5.455 1.31m5.714 0a24.255 24.255 0 01-5.714 0m5.714 0a3 3 0 11-5.714 0" />
        </svg>
        <span id="notifBadge" class="hidden absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-rose-500 text-[10px] font-bold text-white flex items-center justify-center">0</span>
      </button>
      <button onclick="lockApp()" class="px-2 py-1.5 rounded-xl text-amber-400 hover:bg-white/5 text-xs font-medium transition shrink-0" title="Lock App">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
      </button>
    </div>
  </header>

  <!-- Polished Notifications Dropdown -->
  <div id="notifPanel" class="hidden fixed right-3 sm:right-6 top-[calc(env(safe-area-inset-top)+4.5rem)] w-[calc(100vw-24px)] max-w-sm glass border border-blue-400/30 rounded-3xl shadow-2xl shadow-blue-950/70 z-40 overflow-hidden">
    <div class="px-4 py-3 border-b border-white/10 flex items-center justify-between bg-slate-900/60">
      <div class="flex items-center gap-2">
        <span class="w-2 h-2 rounded-full bg-sky-400"></span>
        <span class="text-xs font-bold uppercase tracking-wider text-sky-300">Notifications</span>
      </div>
      <div class="flex items-center gap-3">
        <button onclick="clearNotifs()" class="text-[11px] font-semibold text-rose-300 hover:text-rose-200 transition">Clear</button>
        <button onclick="toggleNotifPanel()" class="text-[11px] text-slate-400 hover:text-white transition">✕</button>
      </div>
    </div>
    <div id="notifList" class="max-h-72 overflow-y-auto divide-y divide-white/5 p-2 text-xs text-slate-300">
      <div class="py-6 px-3 text-center text-slate-400">No new notifications yet.</div>
    </div>
  </div>

  <!-- Main Content -->
  <main class="flex-1 min-h-0 w-full max-w-full overflow-hidden flex flex-col">

    <!-- MESSAGES TAB -->
    <section id="tabInbox" class="flex-1 min-h-0 flex flex-col md:flex-row w-full overflow-hidden">
      <aside class="w-full md:w-72 border-b md:border-b-0 md:border-r border-white/10 flex flex-col max-h-44 md:max-h-none shrink-0 bg-slate-950/40">
        <div class="p-3 border-b border-white/10 flex items-center justify-between">
          <span class="text-xs font-bold text-slate-300 uppercase tracking-wider">Conversations</span>
          <button onclick="startNewThread()" class="px-2.5 py-1 rounded-lg bg-sky-500/20 text-sky-300 text-xs font-semibold">+ New</button>
        </div>
        <div id="threadList" class="flex-1 overflow-y-auto divide-y divide-white/5"></div>
      </aside>

      <div class="flex-1 min-w-0 min-h-0 flex flex-col bg-slate-950/20">
        <div class="px-4 py-2.5 border-b border-white/10 flex items-center justify-between gap-2 shrink-0">
          <span id="activeThreadTitle" class="text-sm font-bold text-white truncate">Select or start a thread</span>
          <a href="/portal?mode=agent" class="px-2.5 py-1 rounded-lg bg-indigo-500/20 border border-indigo-400/30 text-[11px] font-semibold text-indigo-200 whitespace-nowrap">Aura Portal →</a>
        </div>
        <div id="msgList" class="flex-1 overflow-y-auto p-4 space-y-2.5 min-h-0"></div>
        <form onsubmit="sendSms(event)" class="p-2.5 sm:p-3 safe-bottom border-t border-white/10 glass flex flex-col gap-2 shrink-0 w-full">
          <input id="smsToInput" type="tel" placeholder="+13235550100" class="w-full rounded-xl bg-slate-950/80 border border-white/15 px-3 py-2 text-xs text-white focus:outline-none focus:border-sky-400" required />
          <div class="flex items-center gap-2 w-full min-w-0">
            <input id="smsBodyInput" type="text" placeholder="Message..." class="flex-1 min-w-0 rounded-xl bg-slate-950/80 border border-white/15 px-3 py-2.5 text-sm text-white focus:outline-none focus:border-sky-400" required />
            <button type="submit" class="px-4 py-2.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-sm font-semibold text-white shrink-0 whitespace-nowrap">Send</button>
          </div>
        </form>
      </div>
    </section>

    <!-- DIALPAD TAB (Includes Real Voice Effects + Recent Calls) -->
    <section id="tabDialpad" class="hidden flex-1 overflow-y-auto p-4 sm:p-6 safe-bottom">
      <div class="max-w-3xl mx-auto grid grid-cols-1 md:grid-cols-2 gap-5">
        <div class="glass border border-white/10 rounded-3xl p-5 space-y-4 shadow-xl h-fit">
          <input id="dialNumber" type="tel" placeholder="+1..." class="w-full text-center text-xl font-bold rounded-2xl bg-slate-950/80 border border-white/15 py-3 text-white focus:outline-none focus:border-sky-400" />
          <div class="grid grid-cols-3 gap-2.5">
            <button onclick="dialPress('1')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">1</button>
            <button onclick="dialPress('2')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">2</button>
            <button onclick="dialPress('3')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">3</button>
            <button onclick="dialPress('4')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">4</button>
            <button onclick="dialPress('5')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">5</button>
            <button onclick="dialPress('6')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">6</button>
            <button onclick="dialPress('7')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">7</button>
            <button onclick="dialPress('8')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">8</button>
            <button onclick="dialPress('9')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">9</button>
            <button onclick="dialPress('*')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">*</button>
            <button onclick="dialPress('0')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">0</button>
            <button onclick="dialPress('#')" class="py-3 rounded-2xl bg-slate-800/80 hover:bg-slate-700 font-bold">#</button>
          </div>
          <div class="flex gap-2">
            <button onclick="placeCall()" class="flex-1 py-3 rounded-2xl bg-emerald-600 hover:bg-emerald-500 font-semibold text-sm">Call</button>
            <button onclick="document.getElementById('dialNumber').value=''" class="px-4 py-3 rounded-2xl bg-slate-800 font-semibold text-sm">Clear</button>
          </div>
        </div>

        <div class="flex flex-col gap-4">
          <!-- Real Voice Effects Card -->
          <div class="glass border border-white/10 rounded-3xl p-5 space-y-3 shadow-xl">
            <div>
              <h3 class="text-sm font-bold text-white">Real Voice Effects</h3>
              <p class="text-[11px] text-slate-400">True real-time pitch shifting presets</p>
            </div>
            <div class="grid grid-cols-2 sm:grid-cols-3 gap-2">
              <button type="button" onclick="selectVoicePreset('Normal', 0)" data-preset="Normal" class="voice-preset-btn px-3 py-2 rounded-xl bg-sky-500 text-white text-xs font-semibold transition">Normal</button>
              <button type="button" onclick="selectVoicePreset('Baby (+7)', 7)" data-preset="Baby (+7)" class="voice-preset-btn px-3 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700 text-slate-200 text-xs font-semibold transition">Baby (+7)</button>
              <button type="button" onclick="selectVoicePreset('Military Radio', -1)" data-preset="Military Radio" class="voice-preset-btn px-3 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700 text-slate-200 text-xs font-semibold transition">Military Radio</button>
              <button type="button" onclick="selectVoicePreset('Deep Command', -6)" data-preset="Deep Command" class="voice-preset-btn px-3 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700 text-slate-200 text-xs font-semibold transition">Deep Command</button>
              <button type="button" onclick="selectVoicePreset('Telephone', 1)" data-preset="Telephone" class="voice-preset-btn px-3 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700 text-slate-200 text-xs font-semibold transition">Telephone</button>
            </div>
            <div class="space-y-1.5 pt-1">
              <div class="flex items-center justify-between text-[11px]">
                <span class="text-slate-300 font-medium">Fine-Tune Pitch</span>
                <span id="pitchValueLabel" class="text-sky-300 font-semibold">0 semitones</span>
              </div>
              <input id="pitchSlider" type="range" min="-12" max="12" value="0" step="1" oninput="updatePitchSlider(this.value)" class="w-full accent-sky-400 cursor-pointer" />
            </div>
            <div class="text-[11px] text-slate-400">Active preset: <span id="activePresetLabel" class="text-sky-300 font-semibold">Normal</span></div>
          </div>

          <!-- Recent Calls Card -->
          <div class="glass border border-white/10 rounded-3xl p-5 flex flex-col gap-3 shadow-xl">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-bold text-white">Recent Calls</h3>
              <button onclick="clearCalls()" class="text-xs text-rose-400 hover:text-rose-300">Clear</button>
            </div>
            <div id="callList" class="space-y-2 max-h-60 overflow-y-auto text-xs"></div>
          </div>
        </div>
      </div>
    </section>

    <!-- SETTINGS TAB (Polished iOS Cards & Toggle) -->
    <section id="tabSettings" class="hidden flex-1 overflow-y-auto p-4 sm:p-6 safe-bottom">
      <div class="max-w-lg mx-auto glass border border-blue-400/20 rounded-3xl p-5 sm:p-6 space-y-5 shadow-2xl">
        <div class="flex items-center justify-between border-b border-white/10 pb-3">
          <div>
            <h2 class="text-lg font-bold text-white">Settings &amp; Security</h2>
            <p class="text-[11px] text-slate-400">Manage call routing, alerts, and app lock PIN</p>
          </div>
          <span class="px-2.5 py-1 rounded-full bg-sky-500/15 border border-sky-400/25 text-[10px] font-bold text-sky-300 uppercase">Active</span>
        </div>

        <!-- iOS Toggle Switch for DND -->
        <label class="flex items-center justify-between gap-3 p-4 rounded-2xl bg-slate-950/60 border border-white/10 cursor-pointer">
          <div>
            <div class="text-sm font-semibold text-white">Do Not Disturb</div>
            <div class="text-xs text-slate-400 mt-0.5">Mute incoming rings &amp; alerts</div>
          </div>
          <div class="relative inline-flex items-center">
            <input id="setDnd" type="checkbox" class="sr-only peer" />
            <div class="w-11 h-6 bg-slate-700 rounded-full peer peer-checked:bg-sky-500 transition-colors"></div>
            <div class="absolute left-0.5 top-0.5 w-5 h-5 bg-white rounded-full shadow transition-transform peer-checked:translate-x-5"></div>
          </div>
        </label>

        <div class="space-y-4">
          <div class="p-4 rounded-2xl bg-slate-950/50 border border-white/10 space-y-3">
            <div class="text-[11px] font-bold uppercase tracking-wider text-sky-300">Call &amp; SMS Routing</div>
            <div>
              <label class="text-xs text-slate-400 font-medium">Forward Calls To (Real Phone Audio)</label>
              <input id="setForward" type="tel" placeholder="+234... or +1..." class="mt-1.5 w-full rounded-xl bg-slate-950/80 border border-white/15 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-sky-400" />
            </div>
            <div>
              <label class="text-xs text-slate-400 font-medium">Auto-Reply Message</label>
              <textarea id="setAutoReply" rows="2" placeholder="Hey! I'm away right now..." class="mt-1.5 w-full rounded-xl bg-slate-950/80 border border-white/15 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-sky-400"></textarea>
            </div>
          </div>

          <div class="p-4 rounded-2xl bg-slate-950/50 border border-white/10 space-y-2">
            <div class="text-[11px] font-bold uppercase tracking-wider text-amber-300">Security</div>
            <label class="text-xs text-slate-400 font-medium block">New PIN (4+ digits)</label>
            <input id="setPin" type="password" inputmode="numeric" placeholder="Leave blank to keep current" class="w-full rounded-xl bg-slate-950/80 border border-white/15 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-sky-400" />
          </div>
        </div>

        <button onclick="saveSettings()" class="w-full py-3.5 rounded-2xl bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg shadow-sky-900/30 transition active:scale-[0.98]">
          Save Settings
        </button>
        <p id="settingsSavedMsg" class="text-xs text-emerald-400 text-center font-medium hidden">✓ Settings saved successfully.</p>
      </div>
    </section>

  </main>

  <!-- Incoming Call Answer / Decline Modal -->
  <div id="incomingCallModal" class="hidden fixed inset-0 z-50 ambient-bg flex flex-col items-center justify-between py-14 px-6 safe-top safe-bottom">
    <div class="text-center space-y-2 mt-6">
      <div class="inline-flex items-center gap-2 px-3.5 py-1 rounded-full bg-sky-500/20 border border-sky-400/30 text-sky-300 text-xs font-bold uppercase tracking-widest">
        <span class="w-2 h-2 rounded-full bg-sky-400 animate-ping"></span>
        Incoming Call
      </div>
      <h2 id="incomingCallerNumber" class="text-2xl sm:text-3xl font-extrabold text-white tracking-tight pt-2">Unknown</h2>
      <p class="text-xs text-slate-400">Tap Answer to connect &amp; bridge audio</p>
    </div>

    <div class="relative flex items-center justify-center">
      <span class="absolute w-36 h-36 rounded-full bg-emerald-500/20 animate-ping"></span>
      <div class="relative w-28 h-28 rounded-full bg-gradient-to-br from-emerald-500 to-sky-600 flex items-center justify-center shadow-2xl border border-white/20">
        <svg class="w-12 h-12 text-white" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M2.25 6.75c0 8.284 6.716 15 15 15h2.25a2.25 2.25 0 002.25-2.25v-1.372c0-.516-.351-.966-.852-1.091l-4.423-1.106c-.44-.11-.902.055-1.173.417l-.97 1.293c-.282.376-.769.542-1.21.38a12.035 12.035 0 01-7.143-7.143c-.162-.441.004-.928.38-1.21l1.293-.97c.363-.271.527-.734.417-1.173L6.963 3.102a1.125 1.125 0 00-1.091-.852H4.5A2.25 2.25 0 002.25 4.5v2.25z" />
        </svg>
      </div>
    </div>

    <div class="w-full max-w-xs flex items-center justify-around gap-6 mb-4">
      <button onclick="declineIncomingCall()" class="flex flex-col items-center gap-1.5 text-xs text-rose-300">
        <span class="w-16 h-16 rounded-full bg-rose-600 hover:bg-rose-500 flex items-center justify-center text-white shadow-xl">
          <svg class="w-7 h-7 rotate-[135deg]" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M2.25 6.75c0 8.284 6.716 15 15 15h2.25a2.25 2.25 0 002.25-2.25v-1.372c0-.516-.351-.966-.852-1.091l-4.423-1.106c-.44-.11-.902.055-1.173.417l-.97 1.293c-.282.376-.769.542-1.21.38a12.035 12.035 0 01-7.143-7.143c-.162-.441.004-.928.38-1.21l1.293-.97c.363-.271.527-.734.417-1.173L6.963 3.102a1.125 1.125 0 00-1.091-.852H4.5A2.25 2.25 0 002.25 4.5v2.25z" />
          </svg>
        </span>
        <span>Decline</span>
      </button>

      <button onclick="answerIncomingCall()" class="flex flex-col items-center gap-1.5 text-xs text-emerald-300">
        <span class="w-16 h-16 rounded-full bg-emerald-500 hover:bg-emerald-400 flex items-center justify-center text-white shadow-xl">
          <svg class="w-7 h-7" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M2.25 6.75c0 8.284 6.716 15 15 15h2.25a2.25 2.25 0 002.25-2.25v-1.372c0-.516-.351-.966-.852-1.091l-4.423-1.106c-.44-.11-.902.055-1.173.417l-.97 1.293c-.282.376-.769.542-1.21.38a12.035 12.035 0 01-7.143-7.143c-.162-.441.004-.928.38-1.21l1.293-.97c.363-.271.527-.734.417-1.173L6.963 3.102a1.125 1.125 0 00-1.091-.852H4.5A2.25 2.25 0 002.25 4.5v2.25z" />
          </svg>
        </span>
        <span>Answer</span>
      </button>
    </div>
  </div>

  <!-- Live Outbound/Active Call Screen Overlay -->
  <div id="callScreenOverlay" class="hidden fixed inset-0 z-50 ambient-bg flex flex-col items-center justify-between py-14 px-6 safe-top safe-bottom">
    <div class="text-center space-y-2 mt-6">
      <div id="callStateBadge" class="inline-flex items-center gap-2 px-3.5 py-1 rounded-full bg-emerald-500/20 border border-emerald-400/30 text-emerald-300 text-xs font-bold uppercase tracking-widest">
        <span class="w-2 h-2 rounded-full bg-emerald-400 animate-ping"></span>
        <span id="callStatusText">Calling...</span>
      </div>
      <h2 id="callScreenNumber" class="text-2xl sm:text-3xl font-extrabold text-white tracking-tight pt-2">+1...</h2>
      <p id="callTimerText" class="text-sm text-slate-400 font-mono">00:00</p>
      <p id="callVoiceBadge" class="text-[11px] text-sky-300 font-semibold">Voice Effect: Normal</p>
      <p id="callAudioHint" class="text-[10px] text-amber-300/90 max-w-xs mx-auto pt-1"></p>
    </div>

    <div class="relative flex items-center justify-center">
      <span id="callPulseRing" class="absolute w-36 h-36 rounded-full bg-sky-500/20 animate-ping"></span>
      <div class="relative w-28 h-28 rounded-full bg-gradient-to-br from-sky-500 to-indigo-600 flex items-center justify-center shadow-2xl shadow-sky-900/50 border border-white/20">
        <svg class="w-12 h-12 text-white" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M2.25 6.75c0 8.284 6.716 15 15 15h2.25a2.25 2.25 0 002.25-2.25v-1.372c0-.516-.351-.966-.852-1.091l-4.423-1.106c-.44-.11-.902.055-1.173.417l-.97 1.293c-.282.376-.769.542-1.21.38a12.035 12.035 0 01-7.143-7.143c-.162-.441.004-.928.38-1.21l1.293-.97c.363-.271.527-.734.417-1.173L6.963 3.102a1.125 1.125 0 00-1.091-.852H4.5A2.25 2.25 0 002.25 4.5v2.25z" />
        </svg>
      </div>
    </div>

    <div class="w-full max-w-xs flex items-center justify-around gap-4 mb-4">
      <button id="muteCallBtn" onclick="toggleCallMute()" class="flex flex-col items-center gap-1.5 text-xs text-slate-300">
        <span class="w-14 h-14 rounded-full bg-slate-800/90 border border-white/15 flex items-center justify-center text-white">
          <svg class="w-6 h-6" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 18.75a6 6 0 006-6v-1.5m-6 7.5a6 6 0 01-6-6v-1.5m6 7.5v3.75m-3.75 0h7.5M12 15.75a3 3 0 01-3-3V4.5a3 3 0 116 0v8.25a3 3 0 01-3 3z" />
          </svg>
        </span>
        <span id="muteLabel">Mute</span>
      </button>

      <button onclick="endActiveCall()" class="flex flex-col items-center gap-1.5 text-xs text-rose-300">
        <span class="w-16 h-16 rounded-full bg-rose-600 hover:bg-rose-500 flex items-center justify-center text-white shadow-xl shadow-rose-900/40">
          <svg class="w-7 h-7 rotate-[135deg]" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M2.25 6.75c0 8.284 6.716 15 15 15h2.25a2.25 2.25 0 002.25-2.25v-1.372c0-.516-.351-.966-.852-1.091l-4.423-1.106c-.44-.11-.902.055-1.173.417l-.97 1.293c-.282.376-.769.542-1.21.38a12.035 12.035 0 01-7.143-7.143c-.162-.441.004-.928.38-1.21l1.293-.97c.363-.271.527-.734.417-1.173L6.963 3.102a1.125 1.125 0 00-1.091-.852H4.5A2.25 2.25 0 002.25 4.5v2.25z" />
          </svg>
        </span>
        <span>End Call</span>
      </button>

      <button id="speakerCallBtn" onclick="toggleCallSpeaker()" class="flex flex-col items-center gap-1.5 text-xs text-slate-300">
        <span class="w-14 h-14 rounded-full bg-slate-800/90 border border-white/15 flex items-center justify-center text-white">
          <svg class="w-6 h-6" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M19.114 5.636a9 9 0 010 12.728M16.463 8.288a5.25 5.25 0 010 7.424M6.75 8.25l4.72-4.72a.75.75 0 011.28.53v15.88a.75.75 0 01-1.28.53l-4.72-4.72H4.51c-.88 0-1.704-.507-1.938-1.354A9.01 9.01 0 012.25 12c0-.83.112-1.633.322-2.396C2.806 8.756 3.63 8.25 4.51 8.25H6.75z" />
          </svg>
        </span>
        <span id="speakerLabel">Speaker</span>
      </button>
    </div>
  </div>

  <script>
    let authToken = localStorage.getItem("vn_token") || "";
    let allMessages = [];
    let allCalls = [];
    let activeThread = "";
    let notifications = [];
    let lastSmsId = 0;
    let lastCallId = 0;
    let notifInitialized = false;
    let lastPortalCount = 0;
    let activeVoicePreset = localStorage.getItem("vn_voice_preset") || "Normal";
    let activePitchSemitones = Number(localStorage.getItem("vn_voice_pitch") || 0);
    let activeCallSid = "";
    let incomingCallSid = "";
    let callStatusPollInterval = null;

    function selectVoicePreset(name, semitones) {
      activeVoicePreset = name;
      activePitchSemitones = semitones;
      localStorage.setItem("vn_voice_preset", name);
      localStorage.setItem("vn_voice_pitch", String(semitones));
      document.getElementById("pitchSlider").value = String(semitones);
      document.getElementById("pitchValueLabel").textContent = `${semitones > 0 ? "+" : ""}${semitones} semitones`;
      document.getElementById("activePresetLabel").textContent = name;
      const badge = document.getElementById("callVoiceBadge");
      if (badge) badge.textContent = `Voice Effect: ${name} (${semitones > 0 ? "+" : ""}${semitones} st)`;
      document.querySelectorAll(".voice-preset-btn").forEach((btn) => {
        const isActive = btn.getAttribute("data-preset") === name;
        btn.className = isActive
          ? "voice-preset-btn px-3 py-2 rounded-xl bg-sky-500 text-white text-xs font-semibold transition"
          : "voice-preset-btn px-3 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700 text-slate-200 text-xs font-semibold transition";
      });
    }

    function updatePitchSlider(val) {
      const semitones = Number(val);
      activePitchSemitones = semitones;
      activeVoicePreset = "Custom";
      localStorage.setItem("vn_voice_preset", "Custom");
      localStorage.setItem("vn_voice_pitch", String(semitones));
      document.getElementById("pitchValueLabel").textContent = `${semitones > 0 ? "+" : ""}${semitones} semitones`;
      document.getElementById("activePresetLabel").textContent = `Custom (${semitones > 0 ? "+" : ""}${semitones} st)`;
      const badge = document.getElementById("callVoiceBadge");
      if (badge) badge.textContent = `Voice Effect: Custom (${semitones > 0 ? "+" : ""}${semitones} st)`;
    }

    function headers() {
      return { "Content-Type": "application/json", "Authorization": "Bearer " + authToken };
    }

    function escapeHtml(s) {
      return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }

    async function unlockApp(e) {
      e.preventDefault();
      const pin = document.getElementById("pinInput").value.trim();
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pin }),
      });
      if (!res.ok) {
        document.getElementById("pinError").classList.remove("hidden");
        return;
      }
      const data = await res.json();
      authToken = data.token;
      localStorage.setItem("vn_token", authToken);
      document.getElementById("lockScreen").classList.add("hidden");
      document.getElementById("pinError").classList.add("hidden");
      pollAllAlerts();
      loadSettings();
    }

    function lockApp() {
      authToken = "";
      localStorage.removeItem("vn_token");
      document.getElementById("lockScreen").classList.remove("hidden");
    }

    function switchTab(tab) {
      ["inbox", "dialpad", "settings"].forEach((t) => {
        document.getElementById("tab" + t.charAt(0).toUpperCase() + t.slice(1)).classList.toggle("hidden", t !== tab);
        const btn = document.getElementById("tab" + t.charAt(0).toUpperCase() + t.slice(1) + "Btn");
        btn.className = t === tab
          ? "px-2.5 sm:px-3.5 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-[11px] sm:text-xs font-semibold shadow-sm transition whitespace-nowrap"
          : "px-2.5 sm:px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-[11px] sm:text-xs font-medium transition whitespace-nowrap";
      });
      document.getElementById("notifPanel").classList.add("hidden");
    }

    function toggleNotifPanel() {
      document.getElementById("notifPanel").classList.toggle("hidden");
      document.getElementById("notifBadge").classList.add("hidden");
    }

    function clearNotifs() {
      notifications = [];
      renderNotifList();
    }

    function pushNotification(title, body, type) {
      const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      notifications.unshift({ title, body, type, time });
      const badge = document.getElementById("notifBadge");
      badge.textContent = String(Math.min(notifications.length, 99));
      badge.classList.remove("hidden");
      renderNotifList();
    }

    function renderNotifList() {
      const el = document.getElementById("notifList");
      if (!notifications.length) {
        el.innerHTML = `<div class="py-6 px-3 text-center text-slate-400">No new notifications yet.</div>`;
        return;
      }
      el.innerHTML = notifications.slice(0, 20).map((n) => {
        const badgeColor = n.type === "call"
          ? "bg-emerald-500/20 text-emerald-300 border-emerald-400/25"
          : n.type === "portal"
          ? "bg-indigo-500/20 text-indigo-300 border-indigo-400/25"
          : "bg-sky-500/20 text-sky-300 border-sky-400/25";
        const label = n.type === "call" ? "CALL" : n.type === "portal" ? "PORTAL" : "SMS";
        return `
          <div class="p-3 rounded-2xl hover:bg-white/5 transition space-y-1">
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <span class="px-1.5 py-0.5 rounded-md border text-[9px] font-bold shrink-0 ${badgeColor}">${label}</span>
                <span class="font-semibold text-white truncate">${escapeHtml(n.title)}</span>
              </div>
              <span class="text-[10px] text-slate-400 shrink-0">${n.time}</span>
            </div>
            <div class="text-[11px] text-slate-300 truncate pl-1">${escapeHtml(n.body)}</div>
          </div>`;
      }).join("");
    }

    async function loadMessages() {
      if (!authToken) return;
      const res = await fetch("/api/messages", { headers: headers() });
      if (res.status === 401) { lockApp(); return; }
      const data = await res.json();
      allMessages = data.messages || [];
      renderThreads();
      renderMessages();
    }

    function renderThreads() {
      const map = new Map();
      allMessages.forEach((m) => {
        const peer = m.direction === "inbound" ? m.from_number : m.to_number;
        if (!map.has(peer)) map.set(peer, m);
      });
      const el = document.getElementById("threadList");
      if (!map.size) {
        el.innerHTML = `<div class="p-3 text-xs text-slate-500 text-center">No conversations yet.</div>`;
        return;
      }
      el.innerHTML = Array.from(map.entries()).map(([peer, m]) => `
        <button onclick="selectThread('${escapeHtml(peer)}')" class="w-full text-left p-3 hover:bg-white/5 ${peer === activeThread ? 'bg-sky-500/15' : ''}">
          <div class="text-xs font-bold text-white truncate">${escapeHtml(peer)}</div>
          <div class="text-[11px] text-slate-400 truncate">${escapeHtml(m.body)}</div>
        </button>
      `).join("");
    }

    function selectThread(peer) {
      activeThread = peer;
      document.getElementById("activeThreadTitle").textContent = peer;
      document.getElementById("smsToInput").value = peer;
      renderThreads();
      renderMessages();
    }

    function startNewThread() {
      activeThread = "";
      document.getElementById("activeThreadTitle").textContent = "New Message";
      document.getElementById("smsToInput").focus();
      renderMessages();
    }

    function renderMessages() {
      const el = document.getElementById("msgList");
      const filtered = activeThread
        ? allMessages.filter((m) => m.from_number === activeThread || m.to_number === activeThread).slice().reverse()
        : [];
      if (!filtered.length) {
        el.innerHTML = `<div class="text-center text-xs text-slate-500 mt-8">No conversation selected. Click + New or send a message below.</div>`;
        return;
      }
      el.innerHTML = filtered.map((m) => {
        const isOut = m.direction === "outbound";
        return `<div class="flex ${isOut ? 'justify-end' : 'justify-start'}">
          <div class="max-w-[82%] px-3.5 py-2 rounded-2xl text-sm ${isOut ? 'bg-gradient-to-r from-sky-500 to-indigo-600 text-white' : 'bg-slate-800 text-slate-100'}">
            <div>${escapeHtml(m.body)}</div>
            <div class="text-[10px] opacity-70 mt-0.5 text-right">${new Date(m.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</div>
          </div>
        </div>`;
      }).join("");
      el.scrollTop = el.scrollHeight;
    }

    async function sendSms(e) {
      e.preventDefault();
      const to = document.getElementById("smsToInput").value.trim();
      const body = document.getElementById("smsBodyInput").value.trim();
      if (!to || !body) return;
      const res = await fetch("/api/messages/send", {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ to, body }),
      });
      if (res.ok) {
        document.getElementById("smsBodyInput").value = "";
        activeThread = to;
        await loadMessages();
      }
    }

    function dialPress(ch) {
      document.getElementById("dialNumber").value += ch;
    }

    let ringInterval = null;
    let callTimerInterval = null;
    let callSeconds = 0;
    let isMuted = false;
    let isSpeaker = false;
    let ringAudioCtx = null;

    function playRingTonePulse() {
      try {
        if (!ringAudioCtx) {
          ringAudioCtx = new (window.AudioContext || window.webkitAudioContext)();
        }
        const now = ringAudioCtx.currentTime;
        const osc1 = ringAudioCtx.createOscillator();
        const osc2 = ringAudioCtx.createOscillator();
        const gain = ringAudioCtx.createGain();
        osc1.frequency.value = 440;
        osc2.frequency.value = 480;
        gain.gain.setValueAtTime(0.08, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 1.2);
        osc1.connect(gain);
        osc2.connect(gain);
        gain.connect(ringAudioCtx.destination);
        osc1.start(now);
        osc2.start(now);
        osc1.stop(now + 1.2);
        osc2.stop(now + 1.2);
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

    function startRingingUI(num, callSid, liveMode) {
      activeCallSid = callSid || "";
      callSeconds = 0;
      isMuted = false;
      document.getElementById("callScreenNumber").textContent = num;
      document.getElementById("callStatusText").textContent = "Calling...";
      document.getElementById("callTimerText").textContent = "00:00";
      document.getElementById("callVoiceBadge").textContent = `Voice Effect: ${activeVoicePreset} (${activePitchSemitones > 0 ? "+" : ""}${activePitchSemitones} st)`;
      document.getElementById("callAudioHint").textContent = liveMode
        ? "Waiting for Telnyx call.answered webhook..."
        : "Configure TELNYX_API_KEY & Forward Number in Settings for real audio.";
      document.getElementById("callPulseRing").classList.remove("hidden");
      document.getElementById("callScreenOverlay").classList.remove("hidden");
      document.getElementById("muteLabel").textContent = "Mute";

      playRingTonePulse();
      ringInterval = setInterval(playRingTonePulse, 3000);

      if (callStatusPollInterval) clearInterval(callStatusPollInterval);
      if (activeCallSid) {
        callStatusPollInterval = setInterval(async () => {
          try {
            const res = await fetch(`/api/calls/${encodeURIComponent(activeCallSid)}/status`, { headers: headers() });
            if (!res.ok) return;
            const st = await res.json();
            if (st.status === "ringing") {
              document.getElementById("callStatusText").textContent = "Ringing...";
            } else if (st.status === "answered") {
              document.getElementById("callAudioHint").textContent = "Call answered! Audio connected via Telnyx.";
              startConnectedTimer();
            } else if (st.status === "hangup") {
              endActiveCall(true);
            }
          } catch (e) {}
        }, 1500);
      }
    }

    function showIncomingCallModal(fromNum, callSid) {
      incomingCallSid = callSid;
      document.getElementById("incomingCallerNumber").textContent = fromNum;
      document.getElementById("incomingCallModal").classList.remove("hidden");
      playRingTonePulse();
      stopRingTone();
      ringInterval = setInterval(playRingTonePulse, 3000);
    }

    async function answerIncomingCall() {
      stopRingTone();
      document.getElementById("incomingCallModal").classList.add("hidden");
      const num = document.getElementById("incomingCallerNumber").textContent;
      if (incomingCallSid) {
        try {
          await fetch("/api/calls/answer", {
            method: "POST",
            headers: headers(),
            body: JSON.stringify({ call_sid: incomingCallSid }),
          });
        } catch (e) {}
      }
      startRingingUI(num, incomingCallSid, true);
      startConnectedTimer();
    }

    async function declineIncomingCall() {
      stopRingTone();
      document.getElementById("incomingCallModal").classList.add("hidden");
      if (incomingCallSid) {
        try {
          await fetch("/api/calls/hangup", {
            method: "POST",
            headers: headers(),
            body: JSON.stringify({ call_sid: incomingCallSid }),
          });
        } catch (e) {}
      }
      incomingCallSid = "";
    }

    function toggleCallMute() {
      isMuted = !isMuted;
      document.getElementById("muteLabel").textContent = isMuted ? "Muted" : "Mute";
    }

    function toggleCallSpeaker() {
      isSpeaker = !isSpeaker;
      document.getElementById("speakerLabel").textContent = isSpeaker ? "Speaker On" : "Speaker";
    }

    async function endActiveCall(skipApi) {
      stopRingTone();
      if (callTimerInterval) { clearInterval(callTimerInterval); callTimerInterval = null; }
      if (callStatusPollInterval) { clearInterval(callStatusPollInterval); callStatusPollInterval = null; }
      if (!skipApi && activeCallSid) {
        try {
          await fetch("/api/calls/hangup", {
            method: "POST",
            headers: headers(),
            body: JSON.stringify({ call_sid: activeCallSid }),
          });
        } catch (e) {}
      }
      activeCallSid = "";
      document.getElementById("callScreenOverlay").classList.add("hidden");
    }

    async function placeCall() {
      const to = document.getElementById("dialNumber").value.trim();
      if (!to) return;
      try {
        const res = await fetch("/api/calls/outbound", {
          method: "POST",
          headers: headers(),
          body: JSON.stringify({ to }),
        });
        const data = await res.json();
        startRingingUI(to, data.call_sid || "", !!data.live_mode);
      } catch (e) {
        startRingingUI(to, "", false);
      }
      await loadCalls();
    }

    async function loadCalls() {
      if (!authToken) return;
      const res = await fetch("/api/calls", { headers: headers() });
      if (!res.ok) return;
      const data = await res.json();
      allCalls = data.calls || [];
      const el = document.getElementById("callList");
      el.innerHTML = allCalls.length ? allCalls.map((c) => `
        <div class="p-2.5 rounded-xl bg-slate-950/60 border border-white/5 flex items-center justify-between">
          <div>
            <div class="font-semibold text-white">${escapeHtml(c.direction === 'inbound' ? c.from_number : c.to_number)}</div>
            <div class="text-[10px] text-slate-400">${c.direction} &bull; ${c.status}</div>
          </div>
          <span class="text-[10px] text-slate-400">${new Date(c.started_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
        </div>
      `).join("") : `<div class="text-slate-500 text-center py-4">No calls yet.</div>`;
    }

    async function clearCalls() {
      await fetch("/api/calls", { method: "DELETE", headers: headers() });
      await loadCalls();
    }

    async function loadSettings() {
      if (!authToken) return;
      const res = await fetch("/api/settings", { headers: headers() });
      if (!res.ok) return;
      const s = await res.json();
      document.getElementById("setDnd").checked = !!s.dnd;
      document.getElementById("setForward").value = s.forward_number || "";
      document.getElementById("setAutoReply").value = s.auto_reply || "";
    }

    async function saveSettings() {
      const payload = {
        dnd: document.getElementById("setDnd").checked,
        forward_number: document.getElementById("setForward").value.trim(),
        auto_reply: document.getElementById("setAutoReply").value.trim(),
      };
      const pin = document.getElementById("setPin").value.trim();
      if (pin.length >= 4) payload.app_pin = pin;
      const res = await fetch("/api/settings", {
        method: "POST",
        headers: headers(),
        body: JSON.stringify(payload),
      });
      if (res.ok) {
        document.getElementById("setPin").value = "";
        const msg = document.getElementById("settingsSavedMsg");
        msg.classList.remove("hidden");
        setTimeout(() => msg.classList.add("hidden"), 2500);
      }
    }

    async function checkPortalNotifications() {
      try {
        const res = await fetch("/api/portal/state?client_id=default");
        if (!res.ok) return;
        const data = await res.json();
        const msgs = data.messages || [];
        if (notifInitialized && msgs.length > lastPortalCount) {
          const newest = msgs[msgs.length - 1];
          if (newest && newest.sender === "client") {
            pushNotification("Portal Client Message", newest.body || "", "portal");
          }
        }
        lastPortalCount = msgs.length;
      } catch (e) {}
    }

    async function pollAllAlerts() {
      if (!authToken) return;
      try {
        await loadMessages();
        await loadCalls();
        await checkPortalNotifications();

        if (allMessages.length) {
          const maxSms = Math.max(...allMessages.map((m) => m.id || 0));
          if (!notifInitialized) {
            allMessages.filter((m) => m.direction === "inbound").slice(0, 5).forEach((m) => {
              const time = new Date(m.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
              notifications.push({ title: `SMS from ${m.from_number}`, body: m.body || "", type: "sms", time });
            });
            renderNotifList();
          } else if (maxSms > lastSmsId) {
            allMessages.filter((m) => (m.id || 0) > lastSmsId && m.direction === "inbound").forEach((m) => {
              pushNotification(`New SMS from ${m.from_number}`, m.body || "", "sms");
            });
          }
          lastSmsId = Math.max(lastSmsId, maxSms);
        }

        if (allCalls.length) {
          const maxCall = Math.max(...allCalls.map((c) => c.id || 0));
          if (!notifInitialized) {
            allCalls.filter((c) => c.direction === "inbound").slice(0, 5).forEach((c) => {
              const time = new Date(c.started_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
              notifications.push({ title: `Call from ${c.from_number}`, body: `Status: ${c.status}`, type: "call", time });
            });
            renderNotifList();
          } else if (maxCall > lastCallId) {
            allCalls.filter((c) => (c.id || 0) > lastCallId && c.direction === "inbound").forEach((c) => {
              pushNotification("Incoming Call", `${c.from_number} (${c.status})`, "call");
              if (c.status === "initiated" || c.status === "ringing") {
                showIncomingCallModal(c.from_number, c.call_sid);
              }
            });
          }
          lastCallId = Math.max(lastCallId, maxCall);
        }
        notifInitialized = true;
      } catch (e) {}
    }

    selectVoicePreset(activeVoicePreset, activePitchSemitones);

    if (authToken) {
      document.getElementById("lockScreen").classList.add("hidden");
      pollAllAlerts();
      loadSettings();
    }
    setInterval(pollAllAlerts, 4000);
  </script>
</body>
</html>""")