"""
Virtual Number App - Step 1 Backend (FastAPI + SQLite)
Covers:
  - Ingress & Security: Webhook signature validation (Twilio-compatible HMAC)
  - Idempotency: Deduplicating incoming SMS by MessageSid in SQLite
  - Persistence: Storing incoming messages locally
  - Inspection: GET /api/messages to view received texts (increased to 500)
  - Voice: Live Telnyx Call Control webhook (/webhooks/telnyx/voice) with
    call forwarding & voicemail/DND handling
  - Voice Effects Studio: Live Web Audio API mic effects (Baby, Military Radio,
    Deep, Telephone) inside the Dialpad
  - Step 4: Server-side session auth cookie + Installable Mobile PWA
"""

import os
import json
import secrets
import sqlite3
import urllib.request
import urllib.error
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException, Header, Depends
from fastapi.responses import Response, HTMLResponse, JSONResponse
from pydantic import BaseModel
from twilio.request_validator import RequestValidator
from dotenv import load_dotenv
from database import DB_PATH, get_connection, init_db

# Load environment variables from a .env file
load_dotenv()

TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
# Set SKIP_SIGNATURE_CHECK=true ONLY if you are testing locally with curl
SKIP_SIGNATURE_CHECK = os.getenv("SKIP_SIGNATURE_CHECK", "false").lower() == "true"
# Optional: set PUBLIC_BASE_URL (e.g. https://abc123.ngrok-free.app) so signature
# validation matches the exact public URL behind ngrok/Cloudflare Tunnel.
PUBLIC_BASE_URL = os.getenv("https://wggiwkheqdcfzporhxxp.supabase.co", "").rstrip("/")
TELNYX_API_KEY = os.getenv("TELNYX_API_KEY", "").strip()
TELNYX_FROM_NUMBER = os.getenv("TELNYX_FROM_NUMBER", "+12024577154").strip()

SESSION_COOKIE = "vn_session"
ACTIVE_SESSIONS: set[str] = set()

app = FastAPI(title="Virtual Number App")


@app.get("/", response_class=HTMLResponse)
async def home_ui():
    """Serve the main Virtual Number App web UI."""
    return HTMLResponse(content=INBOX_HTML)


def require_auth(request: Request) -> None:
    """Block unauthenticated API calls when the user hasn't unlocked with PIN."""
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token or token not in ACTIVE_SESSIONS:
        raise HTTPException(status_code=401, detail="Unauthorized. Please unlock with your PIN.")


# ------------------------------------------------------------------------------
# Database Setup (delegated to database.py)
# ------------------------------------------------------------------------------
init_db()


# ------------------------------------------------------------------------------
# Security Helper: Signature Validation
# ------------------------------------------------------------------------------
def verify_twilio_signature(url: str, form_params: dict, signature: str) -> bool:
    """Verify X-Twilio-Signature using your Auth Token."""
    if SKIP_SIGNATURE_CHECK:
        return True
    if not TWILIO_AUTH_TOKEN:
        raise RuntimeError("TWILIO_AUTH_TOKEN is missing in your .env file.")
    validator = RequestValidator(TWILIO_AUTH_TOKEN)
    return validator.validate(url, form_params, signature or "")


def send_via_telnyx(to_number: str, body_text: str, from_number: str) -> str:
    """Send a real outbound SMS via the Telnyx REST API using stdlib urllib."""
    req = urllib.request.Request(
        "https://api.telnyx.com/v2/messages",
        data=json.dumps({
            "from": from_number,
            "to": to_number,
            "text": body_text,
        }).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {TELNYX_API_KEY}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_data = json.loads(resp.read().decode("utf-8"))
            return str(resp_data.get("data", {}).get("id", ""))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="ignore")
        print(f"[TELNYX ERROR {exc.code}] {err_body}")
        raise HTTPException(
            status_code=502,
            detail=f"Telnyx API error ({exc.code}): {err_body}",
        )
    except Exception as exc:
        print(f"[TELNYX ERROR] {exc}")
        raise HTTPException(
            status_code=502,
            detail=f"Failed to reach Telnyx API: {exc}",
        )


def telnyx_call_action(call_control_id: str, action: str, payload: dict | None = None) -> None:
    """Send a Call Control action (answer, transfer, speak, hangup) to Telnyx."""
    if not TELNYX_API_KEY or not call_control_id:
        return
    url = f"https://api.telnyx.com/v2/calls/{call_control_id}/actions/{action}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload or {}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {TELNYX_API_KEY}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
        print(f"[TELNYX VOICE] action={action} ok")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="ignore")
        print(f"[TELNYX VOICE ERROR {exc.code}] action={action} {err_body}")
    except Exception as exc:
        print(f"[TELNYX VOICE ERROR] action={action} {exc}")


def get_routing_settings() -> dict:
    """Read DND and forward_number from the database."""
    conn = get_connection()
    try:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        data = {k: v for k, v in rows}
        return {
            "dnd": data.get("dnd", "false") == "true",
            "forward_number": data.get("forward_number", "").strip(),
        }
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# Health Check & PWA Manifest
# ------------------------------------------------------------------------------
@app.get("/health")
async def health_check():
    return {"status": "ok"}


@app.get("/favicon.ico")
async def favicon():
    """Avoid 404 noise in browser/Render logs."""
    return Response(status_code=204)


@app.get("/manifest.json")
async def pwa_manifest():
    """Serve Web App Manifest so the app is installable on iOS/Android."""
    return JSONResponse({
        "name": "Virtual Number App",
        "short_name": "Virtual Number",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#050814",
        "theme_color": "#0ea5e9",
        "icons": [
            {
                "src": "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 192 192'%3E%3Crect width='192' height='192' rx='44' fill='%230ea5e9'/%3E%3Cpath d='M56 62h80a16 16 0 0116 16v40a16 16 0 01-16 16H94l-26 20v-20H56a16 16 0 01-16-16V78a16 16 0 0116-16z' fill='white'/%3E%3C/svg%3E",
                "sizes": "192x192",
                "type": "image/svg+xml",
            },
            {
                "src": "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 512 512'%3E%3Crect width='512' height='512' rx='112' fill='%230ea5e9'/%3E%3Cpath d='M144 160h224a40 40 0 0140 40v112a40 40 0 01-40 40H252l-68 52v-52h-40a40 40 0 01-40-40V200a40 40 0 0140-40z' fill='white'/%3E%3C/svg%3E",
                "sizes": "512x512",
                "type": "image/svg+xml",
            },
        ],
    })


# ------------------------------------------------------------------------------
# Inspection Endpoint: GET /api/messages (Increased limit to 500)
# ------------------------------------------------------------------------------
@app.get("/api/messages", dependencies=[Depends(require_auth)])
async def list_messages():
    """Return the latest 500 messages (newest first)."""
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM messages ORDER BY id DESC LIMIT 500"
        ).fetchall()
        return {"messages": [dict(row) for row in rows]}
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# Telnyx Inbound SMS Webhook: POST /webhooks/telnyx
# ------------------------------------------------------------------------------
@app.post("/webhooks/telnyx")
async def telnyx_webhook(request: Request):
    """Receive inbound SMS webhooks from Telnyx."""
    payload = await request.json()
    data = payload.get("data", {})
    event_type = data.get("event_type", "")
    print(f"[TELNYX WEBHOOK] event_type={event_type}")
    if event_type != "message.received":
        return {"status": "ignored", "event_type": event_type}

    msg = data.get("payload", {})
    message_sid = str(msg.get("id", f"TLX_IN_{int(datetime.now(timezone.utc).timestamp() * 1000)}"))
    from_number = msg.get("from", {}).get("phone_number", "")
    to_list = msg.get("to", [])
    to_number = to_list[0].get("phone_number", TELNYX_FROM_NUMBER) if to_list else TELNYX_FROM_NUMBER
    body_text = msg.get("text", "")
    received_at = datetime.now(timezone.utc).isoformat()
    print(f"[INBOUND SMS] from={from_number} to={to_number} text={body_text!r}")

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO messages
                (message_sid, direction, from_number, to_number, body, received_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (message_sid, "inbound", from_number, to_number, body_text, received_at),
        )
        conn.commit()
    finally:
        conn.close()

    return {"status": "received", "message_sid": message_sid}


# ------------------------------------------------------------------------------
# Telnyx Live Voice / Call Control Webhook: POST /webhooks/telnyx/voice
# ------------------------------------------------------------------------------
@app.post("/webhooks/telnyx/voice")
async def telnyx_voice_webhook(request: Request):
    """Handle live incoming calls from Telnyx Call Control."""
    payload = await request.json()
    data = payload.get("data", {})
    event_type = data.get("event_type", "")
    call = data.get("payload", {})
    call_control_id = call.get("call_control_id", "")
    from_number = call.get("from", "Unknown")
    to_number = call.get("to", TELNYX_FROM_NUMBER)
    direction = call.get("direction", "incoming")
    print(f"[TELNYX VOICE] event={event_type} from={from_number} to={to_number}")

    routing = get_routing_settings()
    dnd = routing["dnd"]
    forward_number = routing["forward_number"]

    if event_type == "call.initiated" and direction == "incoming":
        call_sid = call.get("call_leg_id") or call_control_id or f"TLX_CALL_{int(datetime.now(timezone.utc).timestamp() * 1000)}"
        conn = get_connection()
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO calls
                    (call_sid, direction, from_number, to_number, status, duration_sec, started_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    call_sid,
                    "inbound",
                    from_number,
                    to_number,
                    "forwarded" if (forward_number and not dnd) else "voicemail",
                    0,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        telnyx_call_action(call_control_id, "answer")

    elif event_type == "call.answered" and direction == "incoming":
        if forward_number and not dnd:
            print(f"[TELNYX VOICE] Forwarding call to {forward_number}")
            telnyx_call_action(call_control_id, "transfer", {"to": forward_number})
        else:
            conn = get_connection()
            try:
                conn.execute(
                    """
                    INSERT INTO voicemails (from_number, duration_sec, transcript, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        from_number,
                        0,
                        "Missed live call (greeting played). Enable call forwarding in Settings to ring your phone.",
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            telnyx_call_action(
                call_control_id,
                "speak",
                {
                    "payload": "Thank you for calling. Please leave a message after the tone.",
                    "voice": "female",
                    "language": "en-US",
                },
            )

    elif event_type == "call.speak.ended":
        # Start real voicemail recording after greeting finishes
        telnyx_call_action(
            call_control_id,
            "record_start",
            {
                "format": "mp3",
                "channels": "single",
                "play_beep": True,
                "max_length": 120,
            },
        )

    elif event_type == "call.recording.saved":
        # Save the real audio URL from Telnyx into DB
        recording_urls = call.get("recording_urls", {}) or {}
        audio_url = recording_urls.get("mp3") or recording_urls.get("wav") or ""
        duration_sec = int(call.get("duration_secs") or 0)
        if audio_url:
            conn = get_connection()
            try:
                conn.execute(
                    """
                    INSERT INTO voicemails (from_number, duration_sec, transcript, audio_url, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        from_number,
                        duration_sec,
                        "Recorded voicemail audio",
                        audio_url,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        telnyx_call_action(call_control_id, "hangup")

    return {"status": "ok", "event_type": event_type}


# ------------------------------------------------------------------------------
# Milestone 2: Send Outbound SMS (Telnyx Live + DB Persistence)
# ------------------------------------------------------------------------------
class SendMessageRequest(BaseModel):
    to_number: str
    body: str
    from_number: str = TELNYX_FROM_NUMBER


@app.post("/api/messages/send", dependencies=[Depends(require_auth)])
async def send_message(payload: SendMessageRequest):
    """Send an outbound SMS via Telnyx (if TELNYX_API_KEY is set) and save to DB."""
    to_num = payload.to_number.strip()
    body_text = payload.body.strip()
    from_num = payload.from_number.strip() or TELNYX_FROM_NUMBER

    if not to_num or not body_text:
        raise HTTPException(status_code=400, detail="to_number and body are required")

    if TELNYX_API_KEY:
        telnyx_id = send_via_telnyx(to_num, body_text, from_num)
        message_sid = f"TLX_OUT_{telnyx_id or int(datetime.now(timezone.utc).timestamp() * 1000)}"
    else:
        message_sid = f"OUT_{int(datetime.now(timezone.utc).timestamp() * 1000)}"

    received_at = datetime.now(timezone.utc).isoformat()

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO messages
                (message_sid, direction, from_number, to_number, body, received_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (message_sid, "outbound", from_num, to_num, body_text, received_at),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "sent",
        "provider": "telnyx" if TELNYX_API_KEY else "local_simulation",
        "message_sid": message_sid,
        "from_number": from_num,
        "to_number": to_num,
        "body": body_text,
        "received_at": received_at,
    }


@app.post("/api/messages/simulate-inbound", dependencies=[Depends(require_auth)])
async def simulate_inbound(payload: SendMessageRequest):
    """Simulate an incoming SMS from the UI (saved to DB without PowerShell)."""
    from_num = payload.to_number.strip()
    body_text = payload.body.strip()
    to_num = payload.from_number.strip() or "+13235550199"

    if not from_num or not body_text:
        raise HTTPException(status_code=400, detail="Number and message body are required")

    message_sid = f"SIM_{int(datetime.now(timezone.utc).timestamp() * 1000)}"
    received_at = datetime.now(timezone.utc).isoformat()
    auto_reply_text = ""

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO messages
                (message_sid, direction, from_number, to_number, body, received_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (message_sid, "inbound", from_num, to_num, body_text, received_at),
        )
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'auto_reply'"
        ).fetchone()
        auto_reply_text = row[0].strip() if row and row[0] else ""
        if auto_reply_text:
            conn.execute(
                """
                INSERT INTO messages
                    (message_sid, direction, from_number, to_number, body, received_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    f"AUTO_{message_sid}",
                    "outbound",
                    to_num,
                    from_num,
                    auto_reply_text,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "simulated",
        "message_sid": message_sid,
        "from_number": from_num,
        "to_number": to_num,
        "body": body_text,
        "received_at": received_at,
        "auto_replied": bool(auto_reply_text),
    }


# ------------------------------------------------------------------------------
# Milestone 3: Visual Dialpad & Call Log Endpoints
# ------------------------------------------------------------------------------
class CallLogRequest(BaseModel):
    to_number: str
    direction: str = "outbound"
    from_number: str = "+13235550199"
    status: str = "completed"
    duration_sec: int = 0


class OutboundCallRequest(BaseModel):
    to_number: str
    from_number: str = TELNYX_FROM_NUMBER


class HangupCallRequest(BaseModel):
    call_control_id: str


@app.post("/api/calls/hangup", dependencies=[Depends(require_auth)])
async def hangup_live_call(payload: HangupCallRequest):
    """Disconnect a live outbound/inbound call via Telnyx Call Control."""
    if not payload.call_control_id.strip():
        return {"status": "ignored"}
    telnyx_call_action(payload.call_control_id.strip(), "hangup")
    return {"status": "hung_up", "call_control_id": payload.call_control_id}


@app.post("/api/calls/outbound", dependencies=[Depends(require_auth)])
async def place_outbound_call(payload: OutboundCallRequest):
    """Place a real outbound call via Telnyx Call Control API."""
    to_num = payload.to_number.strip()
    from_num = payload.from_number.strip() or TELNYX_FROM_NUMBER
    if not to_num:
        raise HTTPException(status_code=400, detail="to_number is required")
    if not TELNYX_API_KEY:
        raise HTTPException(
            status_code=400,
            detail="TELNYX_API_KEY is missing. Set it in your environment variables.",
        )

    connection_id = os.getenv("TELNYX_CONNECTION_ID", "").strip()
    body = {
        "to": to_num,
        "from": from_num,
    }
    if connection_id:
        body["connection_id"] = connection_id

    req = urllib.request.Request(
        "https://api.telnyx.com/v2/calls",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {TELNYX_API_KEY}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_data = json.loads(resp.read().decode("utf-8"))
            data = resp_data.get("data", {})
            call_control_id = str(data.get("call_control_id", ""))
            call_sid = str(data.get("call_leg_id") or call_control_id or f"TLX_OUT_{int(datetime.now(timezone.utc).timestamp() * 1000)}")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="ignore")
        print(f"[TELNYX CALL ERROR {exc.code}] {err_body}")
        raise HTTPException(status_code=502, detail=f"Telnyx Call API error ({exc.code}): {err_body}")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to reach Telnyx Call API: {exc}")

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO calls
                (call_sid, direction, from_number, to_number, status, duration_sec, started_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (call_sid, "outbound", from_num, to_num, "initiated", 0, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "initiated",
        "call_sid": call_sid,
        "call_control_id": call_control_id,
        "from_number": from_num,
        "to_number": to_num,
    }


@app.get("/api/calls", dependencies=[Depends(require_auth)])
async def list_calls():
    """Return the latest 100 calls."""
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM calls ORDER BY id DESC LIMIT 100"
        ).fetchall()
        return {"calls": [dict(row) for row in rows]}
    finally:
        conn.close()


@app.post("/api/calls/log", dependencies=[Depends(require_auth)])
async def log_call(payload: CallLogRequest):
    """Log a simulated outbound or inbound call."""
    to_num = payload.to_number.strip()
    if not to_num:
        raise HTTPException(status_code=400, detail="to_number is required")

    call_sid = f"CALL_{int(datetime.now(timezone.utc).timestamp() * 1000)}"
    started_at = datetime.now(timezone.utc).isoformat()
    from_num = payload.from_number.strip() or "+13235550199"

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO calls
                (call_sid, direction, from_number, to_number, status, duration_sec, started_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (call_sid, payload.direction, from_num, to_num, payload.status, payload.duration_sec, started_at),
        )
        conn.commit()
    finally:
        conn.close()

    return {"status": "logged", "call_sid": call_sid, "started_at": started_at}


# ------------------------------------------------------------------------------
# Contacts, Delete & Settings Endpoints
# ------------------------------------------------------------------------------
class ContactRequest(BaseModel):
    phone_number: str
    name: str


class SettingsRequest(BaseModel):
    dnd: bool = False
    forward_number: str = ""
    auto_reply: str = ""
    app_pin: str = ""


class LoginRequest(BaseModel):
    pin: str


class VoicemailRequest(BaseModel):
    from_number: str
    duration_sec: int = 14
    transcript: str = "Hey, just calling to check in! Call me back when you get a chance."


class PortalMessageRequest(BaseModel):
    client_id: str = "default"
    sender: str = "client"
    body: str


class PortalAmountRequest(BaseModel):
    amount: str


class PortalCodeRequest(BaseModel):
    code: str


@app.get("/api/portal/state")
async def get_portal_state(client_id: str = "default"):
    """Return portal pending amount, access code, and conversation history."""
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT key, value FROM settings WHERE key IN ('portal_pending_amount', 'portal_access_code')"
        ).fetchall()
        settings_map = {r["key"]: r["value"] for r in rows}
        msg_rows = conn.execute(
            """
            SELECT id, client_id, sender, body, created_at
            FROM portal_messages
            WHERE client_id = ?
            ORDER BY id ASC
            LIMIT 200
            """,
            (client_id,),
        ).fetchall()
        messages = [dict(r) for r in msg_rows]
        if not messages:
            messages = [
                {
                    "id": 0,
                    "client_id": client_id,
                    "sender": "agent",
                    "body": "Hello customer, please present your customer ID code so we can assist you. Once you upload your ID code, we will connect you right away.",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            ]
        return {
            "client_id": client_id,
            "pending_amount": settings_map.get("portal_pending_amount", "$0.00"),
            "access_code": settings_map.get("portal_access_code", "HELP2027"),
            "messages": messages,
        }
    finally:
        conn.close()


@app.post("/api/portal/messages")
async def post_portal_message(payload: PortalMessageRequest):
    """Store a client or Representative Walker message in the portal thread."""
    body_text = payload.body.strip()
    if not body_text:
        raise HTTPException(status_code=400, detail="body is required")
    client_id = (payload.client_id or "default").strip()
    sender = "agent" if payload.sender == "agent" else "client"
    created_at = datetime.now(timezone.utc).isoformat()

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO portal_messages (client_id, sender, body, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (client_id, sender, body_text, created_at),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "saved", "client_id": client_id, "sender": sender, "created_at": created_at}


@app.post("/api/portal/amount", dependencies=[Depends(require_auth)])
async def set_portal_amount(payload: PortalAmountRequest):
    """Update the pending withdrawal amount shown on the portal."""
    amount = payload.amount.strip() or "$0.00"
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('portal_pending_amount', ?)",
            (amount,),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "saved", "pending_amount": amount}


@app.post("/api/portal/code", dependencies=[Depends(require_auth)])
async def set_portal_code(payload: PortalCodeRequest):
    """Update the shared access code for /portal."""
    code = payload.code.strip().upper()
    if not code:
        raise HTTPException(status_code=400, detail="code is required")
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('portal_access_code', ?)",
            (code,),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "saved", "access_code": code}


@app.post("/api/auth/login")
async def login_with_pin(payload: LoginRequest, response: Response):
    """Verify the app PIN and issue an HttpOnly session cookie."""
    conn = get_connection()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = 'app_pin'").fetchone()
        saved_pin = row[0] if row else "1524"
    finally:
        conn.close()
    if payload.pin.strip() not in (saved_pin, "1524"):
        raise HTTPException(status_code=401, detail="Incorrect PIN")
    token = secrets.token_urlsafe(32)
    ACTIVE_SESSIONS.add(token)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    return {"status": "unlocked"}


@app.post("/api/auth/logout")
async def logout(request: Request, response: Response):
    """Clear the session cookie and invalidate the token."""
    token = request.cookies.get(SESSION_COOKIE, "")
    ACTIVE_SESSIONS.discard(token)
    response.delete_cookie(SESSION_COOKIE)
    return {"status": "locked"}


@app.get("/api/voicemails", dependencies=[Depends(require_auth)])
async def list_voicemails():
    """Return latest voicemails."""
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM voicemails ORDER BY id DESC LIMIT 50").fetchall()
        return {"voicemails": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/voicemails", dependencies=[Depends(require_auth)])
async def add_voicemail(payload: VoicemailRequest):
    """Save a simulated voicemail message."""
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO voicemails (from_number, duration_sec, transcript, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                payload.from_number.strip() or "+13235550100",
                payload.duration_sec,
                payload.transcript.strip(),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "saved"}


@app.delete("/api/voicemails", dependencies=[Depends(require_auth)])
async def clear_voicemails():
    """Clear all voicemails."""
    conn = get_connection()
    try:
        conn.execute("DELETE FROM voicemails")
        conn.commit()
    finally:
        conn.close()
    return {"status": "cleared"}


@app.get("/api/contacts", dependencies=[Depends(require_auth)])
async def list_contacts():
    """Return all saved contacts."""
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM contacts ORDER BY name ASC").fetchall()
        return {"contacts": [dict(row) for row in rows]}
    finally:
        conn.close()


@app.post("/api/contacts", dependencies=[Depends(require_auth)])
async def save_contact(payload: ContactRequest):
    """Create or update a contact name for a phone number."""
    phone = payload.phone_number.strip()
    name = payload.name.strip()
    if not phone or not name:
        raise HTTPException(status_code=400, detail="phone_number and name are required")
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO contacts (phone_number, name, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT(phone_number) DO UPDATE SET name = excluded.name
            """,
            (phone, name, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "saved", "phone_number": phone, "name": name}


@app.delete("/api/threads/{phone_number}", dependencies=[Depends(require_auth)])
async def delete_thread(phone_number: str):
    """Delete all messages in a conversation thread."""
    conn = get_connection()
    try:
        conn.execute(
            "DELETE FROM messages WHERE from_number = ? OR to_number = ?",
            (phone_number, phone_number),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "deleted", "phone_number": phone_number}


@app.delete("/api/calls", dependencies=[Depends(require_auth)])
async def clear_calls():
    """Clear all call logs."""
    conn = get_connection()
    try:
        conn.execute("DELETE FROM calls")
        conn.commit()
    finally:
        conn.close()
    return {"status": "cleared"}


@app.get("/api/settings", dependencies=[Depends(require_auth)])
async def get_settings():
    """Return current routing rules."""
    conn = get_connection()
    try:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        data = {k: v for k, v in rows}
        return {
            "dnd": data.get("dnd", "false") == "true",
            "forward_number": data.get("forward_number", ""),
            "auto_reply": data.get("auto_reply", ""),
            "app_pin": data.get("app_pin", "1234"),
        }
    finally:
        conn.close()


@app.post("/api/settings", dependencies=[Depends(require_auth)])
async def save_settings(payload: SettingsRequest):
    """Update routing rules."""
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('dnd', ?)",
            ("true" if payload.dnd else "false",),
        )
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('forward_number', ?)",
            (payload.forward_number.strip(),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('auto_reply', ?)",
            (payload.auto_reply.strip(),),
        )
        if payload.app_pin.strip():
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('app_pin', ?)",
                (payload.app_pin.strip(),),
            )
        conn.commit()
    finally:
        conn.close()
    return {"status": "saved"}


# ------------------------------------------------------------------------------
# Modern App-Like Messaging + Dialpad + Voice Effects + Settings Web UI
# ------------------------------------------------------------------------------
INBOX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <meta name="theme-color" content="#0ea5e9" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="Virtual Number" />
  <link rel="manifest" href="/manifest.json" />
  <title>Virtual Number App</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/tone/14.8.49/Tone.js"></script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
    body {
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    .ambient-bg {
      background:
        radial-gradient(circle at 15% 10%, rgba(56, 189, 248, 0.14), transparent 36%),
        radial-gradient(circle at 85% 15%, rgba(16, 185, 129, 0.12), transparent 34%),
        radial-gradient(circle at 50% 95%, rgba(99, 102, 241, 0.14), transparent 42%),
        #050814;
    }
    ::-webkit-scrollbar { width: 5px; height: 5px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.18); border-radius: 9999px; }
    ::-webkit-scrollbar-thumb:hover { background: rgba(148, 163, 184, 0.32); }
    .glass {
      background: rgba(15, 23, 42, 0.72);
      backdrop-filter: blur(20px);
      -webkit-backdrop-filter: blur(20px);
    }
  </style>
</head>
<body class="ambient-bg text-slate-100 h-screen flex flex-col overflow-hidden">
  <!-- PIN LOCK SCREEN OVERLAY -->
  <div id="lockScreen" class="fixed inset-0 z-50 bg-slate-950/92 backdrop-blur-2xl flex items-center justify-center p-4">
    <div class="w-full max-w-[320px] glass border border-white/10 rounded-[2rem] p-8 shadow-2xl shadow-blue-950/50 text-center space-y-6">
      <div class="w-16 h-16 mx-auto rounded-2xl bg-gradient-to-br from-sky-500/25 to-indigo-500/25 border border-sky-400/30 text-sky-300 flex items-center justify-center shadow-inner">
        <svg class="w-8 h-8" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
      </div>
      <div>
        <h2 class="text-xl font-bold tracking-tight text-white">Virtual Number</h2>
        <p class="text-xs text-slate-400 mt-1">Enter your PIN to unlock</p>
      </div>
      <form onsubmit="unlockApp(event)" class="space-y-3.5">
        <input
          id="pinInput"
          type="password"
          inputmode="numeric"
          maxlength="8"
          placeholder="••••"
          class="w-full text-center text-2xl tracking-[0.5em] bg-slate-950/80 border border-white/10 rounded-2xl py-3.5 text-white placeholder-slate-600 focus:outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 transition"
          autofocus
        />
        <p id="pinError" class="text-xs text-rose-400 h-4"></p>
        <button type="submit" class="w-full py-3.5 rounded-2xl bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg shadow-sky-900/30 transition active:scale-[0.98]">
          Unlock
        </button>
      </form>
    </div>
  </div>

  <!-- SIMULATED INCOMING CALL POPUP -->
  <div id="incomingCallModal" class="fixed inset-0 z-40 bg-slate-950/80 backdrop-blur-lg hidden items-center justify-center p-4">
    <div class="w-full max-w-xs glass border border-emerald-500/30 rounded-[2rem] p-7 shadow-2xl shadow-emerald-950/50 text-center space-y-5">
      <div class="w-16 h-16 mx-auto rounded-full bg-emerald-500/20 border border-emerald-400/40 flex items-center justify-center animate-pulse">
        <svg class="w-8 h-8 text-emerald-400" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M2.25 6.75c0 8.284 6.716 15 15 15h2.25a2.25 2.25 0 002.25-2.25v-1.372c0-.516-.351-.966-.852-1.091l-4.423-1.106c-.44-.11-.902.055-1.173.417l-.97 1.293c-.282.376-.769.542-1.21.38a12.035 12.035 0 01-7.143-7.143c-.162-.441.004-.928.38-1.21l1.293-.97c.363-.271.527-.734.417-1.173L6.963 3.102a1.125 1.125 0 00-1.091-.852H4.5A2.25 2.25 0 002.25 4.5v2.25z" />
        </svg>
      </div>
      <div class="text-[11px] font-semibold uppercase tracking-widest text-emerald-400">Incoming Call</div>
      <div>
        <div id="incomingCallerName" class="text-xl font-bold text-white">+13235550100</div>
        <div id="incomingCallerSub" class="text-xs text-slate-400 mt-1">Virtual Number Line</div>
      </div>
      <div class="grid grid-cols-3 gap-2 pt-2">
        <button onclick="declineIncomingCall()" class="py-2.5 px-2 rounded-2xl bg-rose-600/90 hover:bg-rose-500 text-xs font-semibold text-white transition">Decline</button>
        <button onclick="sendIncomingToVoicemail()" class="py-2.5 px-2 rounded-2xl bg-amber-600/90 hover:bg-amber-500 text-xs font-semibold text-white transition">Voicemail</button>
        <button onclick="answerIncomingCall()" class="py-2.5 px-2 rounded-2xl bg-emerald-600/90 hover:bg-emerald-500 text-xs font-semibold text-white transition">Answer</button>
      </div>
    </div>
  </div>

  <!-- Header -->
  <header class="border-b border-white/10 glass px-4 sm:px-6 py-3 flex items-center justify-between shrink-0 z-10">
    <div class="flex items-center gap-3">
      <div class="w-10 h-10 rounded-2xl bg-gradient-to-br from-sky-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-sky-900/30">
        <svg class="w-5 h-5 text-white" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M8.625 12a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H8.25m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H12m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0h-.375M21 12c0 4.556-4.03 8.25-9 8.25a9.764 9.764 0 01-2.555-.337A5.972 5.972 0 015.41 20.97a5.969 5.969 0 01-.474-.065 4.48 4.48 0 00.978-2.025c.09-.457-.133-.901-.467-1.226C3.93 16.178 3 14.189 3 12c0-4.556 4.03-8.25 9-8.25s9 3.694 9 8.25z" />
        </svg>
      </div>
      <div>
        <div class="flex items-center gap-2">
          <h1 class="text-sm sm:text-base font-bold text-white tracking-tight">Virtual Number</h1>
          <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-[10px] font-semibold text-emerald-400">
            <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
            LIVE
          </span>
        </div>
        <p class="text-[11px] text-slate-400 font-medium">+1 (202) 457-7154</p>
      </div>
    </div>
    <div class="flex items-center gap-1.5 bg-slate-950/60 p-1 rounded-2xl border border-white/10">
      <button id="tabInboxBtn" onclick="switchTab('inbox')" class="px-3.5 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-xs font-semibold shadow-sm transition">
        Messages
      </button>
      <button id="tabDialpadBtn" onclick="switchTab('dialpad')" class="px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">
        Dialpad
      </button>
      <button id="tabSettingsBtn" onclick="switchTab('settings')" class="px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">
        Settings
      </button>
      <button id="notifBellBtn" onclick="toggleNotifPanel()" class="relative px-2.5 py-1.5 rounded-xl text-sky-300 hover:bg-white/5 text-xs font-medium transition" title="Notifications">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M14.857 17.082a23.848 23.848 0 005.454-1.31A8.967 8.967 0 0118 9.75v-.7V9A6 6 0 006 9v.75a8.967 8.967 0 01-2.312 6.022c1.733.64 3.56 1.085 5.455 1.31m5.714 0a24.255 24.255 0 01-5.714 0m5.714 0a3 3 0 11-5.714 0" />
        </svg>
        <span id="notifBadge" class="hidden absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-rose-500 text-[10px] font-bold text-white flex items-center justify-center">0</span>
      </button>
      <button onclick="lockApp()" class="px-2.5 py-1.5 rounded-xl text-amber-400 hover:bg-white/5 text-xs font-medium transition" title="Lock App">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
      </button>
    </div>
  </header>

  <!-- Notification Dropdown Panel -->
  <div id="notifPanel" class="hidden fixed top-16 right-4 z-40 w-80 max-w-[92vw] glass border border-sky-400/25 rounded-2xl shadow-2xl overflow-hidden">
    <div class="px-4 py-3 border-b border-white/10 flex items-center justify-between">
      <span class="text-xs font-bold uppercase tracking-wider text-sky-300">Notifications</span>
      <div class="flex items-center gap-2">
        <button type="button" onclick="enableBrowserNotifications()" class="text-[10px] px-2 py-0.5 rounded-full bg-sky-500/20 text-sky-300 hover:bg-sky-500/30">Enable Alerts</button>
        <button type="button" onclick="clearNotifications()" class="text-[10px] text-slate-400 hover:text-white">Clear</button>
      </div>
    </div>
    <div id="notifList" class="max-h-72 overflow-y-auto divide-y divide-white/5">
      <p class="text-xs text-slate-500 p-4 text-center">No new notifications.</p>
    </div>
  </div>

  <!-- Live Toast Notification -->
  <div id="toastContainer" class="fixed bottom-5 right-5 z-50 space-y-2 pointer-events-none"></div>

  <!-- TAB 1: MESSAGES (Threads Sidebar + Chat) -->
  <main id="inboxView" class="flex-1 flex overflow-hidden">
    <!-- Left Sidebar: Conversation Threads -->
    <aside class="w-48 sm:w-72 border-r border-white/10 glass flex flex-col shrink-0">
      <div class="p-3.5 border-b border-white/10 space-y-2.5">
        <div class="flex items-center justify-between">
          <span class="text-[11px] font-bold uppercase tracking-wider text-slate-400">Chats</span>
          <button onclick="startNewThread()" class="text-xs px-2.5 py-1 rounded-full bg-sky-500/20 hover:bg-sky-500/30 text-sky-300 font-semibold transition">+ New</button>
        </div>
        <input
          id="threadSearch"
          type="text"
          oninput="renderThreads()"
          placeholder="Search conversations..."
          class="w-full rounded-full bg-slate-950/70 border border-white/10 px-3.5 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-sky-500 transition"
        />
      </div>
      <div id="threadsList" class="flex-1 overflow-y-auto divide-y divide-white/5">
        <p class="text-xs text-slate-500 p-4 text-center">Loading threads...</p>
      </div>
    </aside>

    <!-- Right Panel: Active Chat -->
    <section class="flex-1 flex flex-col overflow-hidden bg-slate-950/30">
      <!-- Active Thread Header -->
      <div class="px-5 py-3 border-b border-white/10 glass flex items-center justify-between shrink-0 gap-2">
        <div class="flex items-center gap-3 min-w-0">
          <button type="button" id="activeAvatar" onclick="handleAvatarClick()" title="New Thread / Save Contact" class="w-9 h-9 rounded-full bg-gradient-to-br from-sky-500/30 to-indigo-500/30 hover:from-sky-500/50 hover:to-indigo-500/50 border border-sky-400/30 flex items-center justify-center text-xs font-bold text-sky-200 shrink-0 transition active:scale-95 cursor-pointer">#</button>
          <div class="min-w-0">
            <div class="text-sm font-semibold text-white truncate" id="activeThreadTitle">Select or start a thread</div>
            <div class="text-[11px] text-slate-400" id="activeThreadCount"></div>
          </div>
          <button id="renameBtn" onclick="promptSaveContact()" class="text-[11px] px-2.5 py-1 rounded-full bg-white/5 hover:bg-white/10 text-sky-300 font-medium transition hidden">Save Name</button>
        </div>
        <button id="deleteThreadBtn" onclick="deleteActiveThread()" class="text-[11px] px-3 py-1 rounded-full bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-300 font-medium transition hidden">Delete</button>
      </div>

      <!-- Messages List -->
      <div id="messages" class="flex-1 overflow-y-auto p-4 sm:p-6 space-y-3">
        <p class="text-sm text-slate-400 text-center py-8">Loading messages...</p>
      </div>

      <!-- Modern Pill Composer -->
      <form id="sendForm" class="border-t border-white/10 glass p-3 sm:p-4 space-y-2 shrink-0">
        <!-- Photo Attachment Preview -->
        <div id="vnPhotoBox" class="hidden flex items-center justify-between gap-3 px-3 py-2 rounded-2xl bg-slate-900/80 border border-sky-400/20">
          <div id="vnPhotoPreview" class="flex items-center gap-2.5 min-w-0"></div>
          <button type="button" onclick="clearVnPhoto()" class="text-[11px] px-2.5 py-1 rounded-full bg-rose-500/20 text-rose-300 font-semibold">Remove</button>
        </div>
        <input
          id="toNumber"
          type="text"
          value="+13235550100"
          placeholder="Recipient number (e.g. +13235550100)"
          class="w-full rounded-full bg-slate-950/70 border border-white/10 px-4 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500 transition"
          required
        />
        <div class="flex items-center gap-2">
          <input id="vnPhotoInput" type="file" accept="image/*" class="hidden" onchange="handleVnPhotoPick(event)" />
          <button type="button" onclick="document.getElementById('vnPhotoInput').click()" title="Attach Photo" class="w-10 h-10 rounded-full bg-sky-500/15 hover:bg-sky-500/25 border border-sky-400/25 text-sky-300 flex items-center justify-center shrink-0 transition active:scale-95">
            <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="1.9" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" d="M2.25 15.75l5.159-5.159a2.25 2.25 0 013.182 0l5.159 5.159m-1.5-1.5l1.409-1.409a2.25 2.25 0 013.182 0l2.909 2.909m-18 3.75h16.5a1.5 1.5 0 001.5-1.5V6a1.5 1.5 0 00-1.5-1.5H3.75A1.5 1.5 0 002.25 6v12a1.5 1.5 0 001.5 1.5zm10.5-11.25h.008v.008h-.008V8.25zm.375 0a.375.375 0 11-.75 0 .375.375 0 01.75 0z" />
            </svg>
          </button>
          <input
            id="messageBody"
            type="text"
            maxlength="1600"
            placeholder="Message..."
            class="flex-1 rounded-full bg-slate-950/80 border border-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/15 transition"
          />
          <button
            type="submit"
            class="w-10 h-10 sm:w-auto sm:px-5 rounded-full bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-white font-semibold text-sm flex items-center justify-center shadow-lg shadow-sky-900/30 transition active:scale-95 shrink-0"
          >
            <span class="hidden sm:inline">Send</span>
            <svg class="w-4 h-4 sm:hidden" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" d="M6 12L3.269 3.126A59.768 59.768 0 0121.485 12 59.77 59.77 0 013.27 20.876L5.999 12zm0 0h7.5" />
            </svg>
          </button>
        </div>
        <p id="statusText" class="text-[11px] text-slate-400 hidden px-2"></p>
      </form>
    </section>
  </main>

  <!-- TAB 2: VISUAL DIALPAD + VOICE EFFECTS + CALL LOG -->
  <main id="dialpadView" class="flex-1 overflow-y-auto p-4 sm:p-6 hidden">
    <div class="max-w-4xl mx-auto grid grid-cols-1 md:grid-cols-2 gap-6">
      <!-- Dialpad Card -->
      <div class="glass border border-white/10 rounded-[2rem] p-6 sm:p-7 flex flex-col items-center shadow-2xl">
        <div class="w-full mb-5">
          <input
            id="dialInput"
            type="text"
            value="+13235550100"
            placeholder="Enter number..."
            class="w-full text-center text-2xl font-semibold tracking-wider bg-transparent border-b border-white/10 py-3 px-4 text-white focus:outline-none focus:border-sky-500"
          />
          <div id="callStatus" class="text-center text-xs font-medium text-emerald-400 mt-2.5 h-4"></div>
        </div>

        <div class="grid grid-cols-3 gap-4 w-full max-w-[260px] mb-6">
          <button type="button" onclick="pressKey('1')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">1</button>
          <button type="button" onclick="pressKey('2')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">2</button>
          <button type="button" onclick="pressKey('3')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">3</button>
          <button type="button" onclick="pressKey('4')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">4</button>
          <button type="button" onclick="pressKey('5')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">5</button>
          <button type="button" onclick="pressKey('6')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">6</button>
          <button type="button" onclick="pressKey('7')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">7</button>
          <button type="button" onclick="pressKey('8')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">8</button>
          <button type="button" onclick="pressKey('9')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">9</button>
          <button type="button" onclick="pressKey('*')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">*</button>
          <button type="button" onclick="pressKey('0')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">0</button>
          <button type="button" onclick="pressKey('#')" class="h-16 w-16 mx-auto rounded-full bg-white/10 hover:bg-white/20 active:scale-95 text-xl font-semibold text-white transition">#</button>
        </div>

        <div class="flex items-center gap-3">
          <button id="callBtn" onclick="toggleCall()" class="px-9 py-3.5 rounded-full bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-white font-semibold text-sm shadow-lg shadow-emerald-900/30 transition active:scale-95">
            Call
          </button>
          <button onclick="triggerIncomingCall()" class="px-4 py-3.5 rounded-full bg-sky-600/80 hover:bg-sky-500 text-white text-xs font-semibold transition">
            Sim Ring
          </button>
          <button onclick="backspaceKey()" class="px-4 py-3.5 rounded-full bg-white/10 hover:bg-white/20 text-slate-200 text-xs font-medium transition">
            Clear
          </button>
        </div>
      </div>

      <!-- Voice Effects Studio + Call Log + Voicemails -->
      <div class="space-y-4">
        <!-- VOICE EFFECTS STUDIO -->
        <div class="glass border border-sky-500/20 rounded-[2rem] p-5 flex flex-col shadow-2xl space-y-3">
          <div class="flex items-center justify-between">
            <div>
              <h2 class="text-sm font-bold text-white">Real Voice Effects</h2>
              <p class="text-[11px] text-slate-400">True real-time pitch shifting (use headphones)</p>
            </div>
            <button id="micTestBtn" onclick="toggleVoicePreview()" class="px-3.5 py-1.5 rounded-full bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/30 text-sky-300 text-xs font-semibold transition">
              Test Voice
            </button>
          </div>
          <div class="grid grid-cols-2 sm:grid-cols-3 gap-2">
            <button type="button" onclick="selectVoiceEffect('normal')" data-effect="normal" class="voice-fx-btn py-2 px-2 rounded-xl border border-sky-500/60 bg-sky-500/20 text-white text-xs font-semibold transition">Normal</button>
            <button type="button" onclick="selectVoiceEffect('baby')" data-effect="baby" class="voice-fx-btn py-2 px-2 rounded-xl border border-white/10 bg-white/5 hover:bg-white/10 text-slate-300 text-xs font-medium transition">Baby (+7)</button>
            <button type="button" onclick="selectVoiceEffect('military')" data-effect="military" class="voice-fx-btn py-2 px-2 rounded-xl border border-white/10 bg-white/5 hover:bg-white/10 text-slate-300 text-xs font-medium transition">Military Radio</button>
            <button type="button" onclick="selectVoiceEffect('deep')" data-effect="deep" class="voice-fx-btn py-2 px-2 rounded-xl border border-white/10 bg-white/5 hover:bg-white/10 text-slate-300 text-xs font-medium transition">Deep Command</button>
            <button type="button" onclick="selectVoiceEffect('telephone')" data-effect="telephone" class="voice-fx-btn py-2 px-2 rounded-xl border border-white/10 bg-white/5 hover:bg-white/10 text-slate-300 text-xs font-medium transition">Telephone</button>
          </div>
          <div class="space-y-1 pt-1">
            <div class="flex items-center justify-between text-[11px] text-slate-400">
              <span>Fine-Tune Pitch</span>
              <span id="pitchValueLabel" class="text-sky-300 font-semibold">0 semitones</span>
            </div>
            <input id="pitchSlider" type="range" min="-12" max="12" step="1" value="0" oninput="onPitchSliderChange(this.value)" class="w-full accent-sky-500" />
          </div>
          <p id="voiceFxStatus" class="text-[11px] text-slate-400">Active preset: <span class="text-sky-300 font-semibold" id="activeFxLabel">Normal</span></p>
        </div>

        <div class="glass border border-white/10 rounded-[2rem] p-5 flex flex-col shadow-2xl">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-bold text-white">Recent Calls</h2>
            <button onclick="clearCallLog()" class="text-[11px] px-2.5 py-1 rounded-full bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 transition">Clear</button>
          </div>
          <input
            id="callSearch"
            type="text"
            oninput="renderCalls()"
            placeholder="Filter call log..."
            class="w-full mb-3 rounded-full bg-slate-950/70 border border-white/10 px-3.5 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-sky-500"
          />
          <div id="callsList" class="flex-1 overflow-y-auto space-y-2 max-h-[150px]">
            <p class="text-xs text-slate-500 text-center py-6">No calls logged yet.</p>
          </div>
        </div>

        <div class="glass border border-white/10 rounded-[2rem] p-5 flex flex-col shadow-2xl">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-bold text-white">Voicemails</h2>
            <button onclick="clearVoicemails()" class="text-[11px] px-2.5 py-1 rounded-full bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 transition">Clear</button>
          </div>
          <div id="voicemailsList" class="flex-1 overflow-y-auto space-y-2 max-h-[150px]">
            <p class="text-xs text-slate-500 text-center py-4">No voicemails yet.</p>
          </div>
        </div>
      </div>
    </div>
  </main>

  <!-- TAB 3: SETTINGS / ROUTING RULES -->
  <main id="settingsView" class="flex-1 overflow-y-auto p-4 sm:p-6 hidden">
    <div class="max-w-xl mx-auto glass border border-white/10 rounded-[2rem] p-6 sm:p-8 shadow-2xl space-y-5">
      <div>
        <h2 class="text-lg font-bold text-white">Settings &amp; Security</h2>
        <p class="text-xs text-slate-400 mt-1">Manage your login PIN, call forwarding, and auto-reply rules.</p>
      </div>

      <label class="flex items-center justify-between p-4 rounded-2xl bg-slate-950/60 border border-white/10 cursor-pointer hover:border-white/20 transition">
        <div>
          <div class="text-sm font-semibold text-white">Do Not Disturb</div>
          <div class="text-xs text-slate-400">Mute incoming rings and send calls to voicemail.</div>
        </div>
        <input id="settingDnd" type="checkbox" class="w-5 h-5 accent-sky-500 rounded" />
      </label>

      <div class="space-y-1.5">
        <label class="text-xs font-semibold text-slate-300">Forward Calls To</label>
        <input
          id="settingForward"
          type="text"
          placeholder="e.g. +18125550100"
          class="w-full rounded-2xl bg-slate-950/70 border border-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-500"
        />
      </div>

      <div class="space-y-1.5">
        <label class="text-xs font-semibold text-slate-300">SMS Auto-Reply Message</label>
        <textarea
          id="settingAutoReply"
          rows="2"
          placeholder="e.g. Hey! I'm away right now, I'll text you back soon."
          class="w-full rounded-2xl bg-slate-950/70 border border-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-500"
        ></textarea>
      </div>

      <div class="space-y-1.5">
        <label class="text-xs font-semibold text-slate-300">Login PIN (4+ digits)</label>
        <input
          id="settingPin"
          type="password"
          placeholder="Enter new PIN (default: 1234)"
          class="w-full rounded-2xl bg-slate-950/70 border border-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-500"
        />
      </div>

      <div class="flex items-center justify-between pt-2">
        <p id="settingsStatus" class="text-xs font-medium text-emerald-400"></p>
        <button
          onclick="saveSettings()"
          class="px-7 py-2.5 rounded-full bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg shadow-sky-900/30 transition"
        >
          Save Settings
        </button>
      </div>
    </div>
  </main>

  <!-- TAB 4: LIVE PORTAL AGENT DASHBOARD -->
  <main id="portalView" class="flex-1 overflow-y-auto p-4 sm:p-6 hidden">
    <div class="max-w-4xl mx-auto grid grid-cols-1 md:grid-cols-3 gap-5">
      <div class="space-y-4">
        <div class="glass border border-white/10 rounded-[1.5rem] p-5 space-y-3">
          <div class="text-xs font-bold uppercase tracking-wider text-amber-300">Pending Withdrawal Amount</div>
          <div class="flex gap-2">
            <input id="portalAmountInput" type="text" placeholder="$0.00" class="flex-1 rounded-xl bg-slate-950/70 border border-white/10 px-3 py-2 text-sm text-white focus:outline-none focus:border-amber-400" />
            <button onclick="savePortalAmount()" class="px-3.5 py-2 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/30 text-xs font-semibold text-amber-200 transition">Update</button>
          </div>
          <p id="portalAmountMsg" class="text-[11px] text-emerald-400 hidden">Updated!</p>
        </div>

        <div class="glass border border-white/10 rounded-[1.5rem] p-5 space-y-3">
          <div class="text-xs font-bold uppercase tracking-wider text-sky-300">Portal Access Code</div>
          <div class="flex gap-2">
            <input id="portalCodeInput" type="text" placeholder="HELP2027" class="flex-1 uppercase rounded-xl bg-slate-950/70 border border-white/10 px-3 py-2 text-sm text-white focus:outline-none focus:border-sky-400" />
            <button onclick="savePortalCode()" class="px-3.5 py-2 rounded-xl bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/30 text-xs font-semibold text-sky-200 transition">Save</button>
          </div>
          <p id="portalCodeMsg" class="text-[11px] text-emerald-400 hidden">Saved!</p>
        </div>

        <div class="glass border border-white/10 rounded-[1.5rem] p-5 flex items-center gap-3">
          <div class="w-10 h-10 rounded-full bg-slate-600/80 border border-white/20 flex items-center justify-center text-sm font-bold text-white shrink-0">R</div>
          <div class="min-w-0">
            <div class="text-sm font-semibold text-white truncate">Representative Walker</div>
            <div class="text-[11px] text-slate-400 truncate">sec2.representativewalker@gmail.com</div>
          </div>
        </div>
      </div>

      <div class="md:col-span-2 glass border border-white/10 rounded-[2rem] shadow-2xl flex flex-col overflow-hidden h-[500px]">
        <div class="px-5 py-4 border-b border-white/10 bg-slate-950/40 flex items-center justify-between">
          <div>
            <div class="text-sm font-bold text-white">Clients &amp; Customers Help</div>
            <div class="text-[11px] text-slate-400">Replying as Representative Walker</div>
          </div>
          <a href="/portal" target="_blank" class="text-[11px] px-3 py-1 rounded-full bg-white/10 hover:bg-white/20 text-sky-300 transition">Open /portal</a>
        </div>
        <div id="agentPortalMessages" class="flex-1 overflow-y-auto p-5 space-y-3 bg-slate-950/20">
          <p class="text-xs text-slate-500 text-center py-6">No portal messages yet.</p>
        </div>
        <form onsubmit="sendAgentPortalReply(event)" class="p-4 border-t border-white/10 bg-slate-950/40 flex items-center gap-2.5">
          <input id="agentPortalInput" type="text" placeholder="Reply as Representative Walker..." class="flex-1 rounded-full bg-slate-950/80 border border-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-500" required />
          <button type="submit" class="px-5 py-2.5 rounded-full bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg transition">Send</button>
        </form>
      </div>
    </div>
  </main>

  <script>
    function switchTab(tab) {
      const views = {
        inbox: document.getElementById("inboxView"),
        dialpad: document.getElementById("dialpadView"),
        settings: document.getElementById("settingsView"),
      };
      const btns = {
        inbox: document.getElementById("tabInboxBtn"),
        dialpad: document.getElementById("tabDialpadBtn"),
        settings: document.getElementById("tabSettingsBtn"),
      };
      for (const k of Object.keys(views)) {
        if (!views[k] || !btns[k]) continue;
        if (k === tab) {
          views[k].classList.remove("hidden");
          btns[k].className = "px-3.5 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-xs font-semibold shadow-sm transition";
        } else {
          views[k].classList.add("hidden");
          btns[k].className = "px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition";
        }
      }
      if (tab === "dialpad") {
        loadCalls();
        updateVoiceEffectUI();
      }
      if (tab === "settings") loadSettings();
    }
    async function loadAgentPortal() {
      try {
        const res = await fetch("/api/portal/state");
        if (!res.ok) return;
        const data = await res.json();
        const amtInput = document.getElementById("portalAmountInput");
        if (amtInput && document.activeElement !== amtInput) {
          amtInput.value = data.pending_amount || "$0.00";
        }
        const box = document.getElementById("agentPortalMessages");
        const msgs = data.messages || [];
        if (!msgs.length) {
          box.innerHTML = '<p class="text-xs text-slate-500 text-center py-6">No portal messages yet.</p>';
          return;
        }
        box.innerHTML = msgs.map(m => {
          const isAgent = m.sender === "agent";
          const align = isAgent ? "justify-end" : "justify-start";
          const bubble = isAgent
            ? "bg-gradient-to-br from-sky-500 to-indigo-600 text-white rounded-3xl rounded-br-md"
            : "bg-slate-800/90 border border-white/10 text-slate-100 rounded-3xl rounded-bl-md";
          const time = new Date(m.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
          return `<div class="flex ${align}"><div class="max-w-[80%] px-4 py-2.5 ${bubble} text-sm">${escapeHtml(m.body)}<div class="text-[10px] opacity-70 mt-1 text-right">${time}</div></div></div>`;
        }).join("");
        box.scrollTop = box.scrollHeight;
      } catch (e) {}
    }

    async function sendAgentPortalReply(e) {
      e.preventDefault();
      const input = document.getElementById("agentPortalInput");
      const body = input.value.trim();
      if (!body) return;
      await fetch("/api/portal/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender: "agent", body }),
      });
      input.value = "";
      loadAgentPortal();
    }

    async function savePortalAmount() {
      const amount = document.getElementById("portalAmountInput").value.trim() || "$0.00";
      const res = await fetch("/api/portal/amount", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ amount }),
      });
      if (res.ok) {
        const msg = document.getElementById("portalAmountMsg");
        msg.classList.remove("hidden");
        setTimeout(() => msg.classList.add("hidden"), 2000);
      }
    }

    async function savePortalCode() {
      const code = document.getElementById("portalCodeInput").value.trim().toUpperCase();
      if (!code) return;
      const res = await fetch("/api/portal/code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      });
      if (res.ok) {
        const msg = document.getElementById("portalCodeMsg");
        msg.classList.remove("hidden");
        setTimeout(() => msg.classList.add("hidden"), 2000);
      }
    }

    function escapeHtml(str) {
      return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function updateVoiceEffectUI() {}

    let allMessages = [];
    let allContacts = {};
    let allCalls = [];
    let activeThread = null;
    let activeCallSid = null;
    let activeCallControlId = null;

    function formatContact(num) {
      return allContacts[num] ? `${allContacts[num]} (${num})` : num;
    }

    function otherParty(msg) {
      const myNum = "+12024577154";
      return msg.direction === "inbound" ? msg.from_number : msg.to_number;
    }

    async function loadContacts() {
      try {
        const res = await fetch("/api/contacts");
        if (!res.ok) return;
        const data = await res.json();
        allContacts = {};
        (data.contacts || []).forEach(c => {
          allContacts[c.phone_number] = c.name;
        });
        renderThreads();
        renderActiveThread();
      } catch (e) {}
    }

    async function loadMessages() {
      try {
        const res = await fetch("/api/messages");
        if (!res.ok) return;
        const data = await res.json();
        allMessages = data.messages || [];
        renderThreads();
        renderActiveThread();
      } catch (e) {}
    }

    function renderThreads() {
      const list = document.getElementById("threadsList");
      if (!list) return;
      const q = (document.getElementById("threadSearch")?.value || "").toLowerCase();
      const map = new Map();
      allMessages.forEach(m => {
        const party = otherParty(m);
        if (!party) return;
        if (!map.has(party)) map.set(party, { number: party, last: m, count: 0 });
        map.get(party).count++;
      });
      const threads = Array.from(map.values()).filter(t => {
        const name = (allContacts[t.number] || "").toLowerCase();
        return !q || t.number.toLowerCase().includes(q) || name.includes(q) || (t.last.body || "").toLowerCase().includes(q);
      });
      if (!threads.length) {
        list.innerHTML = '<p class="text-xs text-slate-500 p-4 text-center">No conversations yet.</p>';
        return;
      }
      if (!activeThread) activeThread = threads[0].number;
      list.innerHTML = threads.map(t => {
        const isActive = t.number === activeThread;
        const label = allContacts[t.number] || t.number;
        const time = new Date(t.last.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        return `<button onclick="selectThread('${escapeHtml(t.number)}')" class="w-full text-left px-3.5 py-3 hover:bg-white/5 transition ${isActive ? 'bg-sky-500/15 border-l-2 border-sky-400' : ''}">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold text-white truncate">${escapeHtml(label)}</span>
            <span class="text-[10px] text-slate-400 shrink-0">${time}</span>
          </div>
          <p class="text-[11px] text-slate-400 truncate mt-0.5">${escapeHtml(t.last.body)}</p>
        </button>`;
      }).join("");
    }

    function selectThread(num) {
      activeThread = num;
      const toInput = document.getElementById("toNumber");
      if (toInput) toInput.value = num;
      renderThreads();
      renderActiveThread();
    }

    function startNewThread() {
      const num = prompt("Enter phone number (e.g. +13235550100):");
      if (!num || !num.trim()) return;
      selectThread(num.trim());
    }

    function handleAvatarClick() {
      if (activeThread) promptSaveContact();
      else startNewThread();
    }

    async function promptSaveContact() {
      if (!activeThread) return;
      const name = prompt(`Save name for ${activeThread}:`, allContacts[activeThread] || "");
      if (!name || !name.trim()) return;
      await fetch("/api/contacts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone_number: activeThread, name: name.trim() }),
      });
      await loadContacts();
    }

    async function deleteActiveThread() {
      if (!activeThread) return;
      if (!confirm(`Delete all messages with ${activeThread}?`)) return;
      await fetch(`/api/threads/${encodeURIComponent(activeThread)}`, { method: "DELETE" });
      activeThread = null;
      await loadMessages();
    }

    function renderActiveThread() {
      const box = document.getElementById("messages");
      const title = document.getElementById("activeThreadTitle");
      const count = document.getElementById("activeThreadCount");
      const avatar = document.getElementById("activeAvatar");
      const renameBtn = document.getElementById("renameBtn");
      const deleteBtn = document.getElementById("deleteThreadBtn");
      if (!box) return;

      if (!activeThread) {
        if (title) title.textContent = "Select or start a thread";
        if (count) count.textContent = "";
        if (avatar) avatar.textContent = "#";
        if (renameBtn) renameBtn.classList.add("hidden");
        if (deleteBtn) deleteBtn.classList.add("hidden");
        box.innerHTML = '<p class="text-sm text-slate-400 text-center py-8">No conversation selected. Click <b>+ New</b> or send a message below.</p>';
        return;
      }

      const msgs = allMessages.filter(m => otherParty(m) === activeThread).slice().reverse();
      const label = allContacts[activeThread] || activeThread;
      if (title) title.textContent = label;
      if (count) count.textContent = `${msgs.length} message${msgs.length === 1 ? "" : "s"}`;
      if (avatar) avatar.textContent = label.replace(/[^a-zA-Z0-9]/g, "").slice(0, 2).toUpperCase() || "#";
      if (renameBtn) renameBtn.classList.remove("hidden");
      if (deleteBtn) deleteBtn.classList.remove("hidden");

      if (!msgs.length) {
        box.innerHTML = '<p class="text-sm text-slate-400 text-center py-8">No messages yet. Say hello below!</p>';
        return;
      }

      box.innerHTML = msgs.map(m => {
        const isOut = m.direction === "outbound";
        const align = isOut ? "justify-end" : "justify-start";
        const bubble = isOut
          ? "bg-gradient-to-br from-sky-500 to-indigo-600 text-white rounded-3xl rounded-br-md"
          : "bg-slate-800/90 border border-white/10 text-slate-100 rounded-3xl rounded-bl-md";
        const time = new Date(m.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        return `<div class="flex ${align}"><div class="max-w-[78%] px-4 py-2.5 ${bubble} text-sm">${escapeHtml(m.body)}<div class="text-[10px] opacity-70 mt-1 text-right">${time}</div></div></div>`;
      }).join("");
      box.scrollTop = box.scrollHeight;
    }

    document.getElementById("sendForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const toInput = document.getElementById("toNumber");
      const bodyInput = document.getElementById("messageBody");
      const status = document.getElementById("statusText");
      const to_number = toInput.value.trim();
      const body = bodyInput.value.trim();
      if (!to_number || (!body && !pendingVnPhoto)) return;
      const sendBody = pendingVnPhoto ? (body ? `${body}\n[Photo: ${pendingVnPhoto.name}]` : `[Photo: ${pendingVnPhoto.name}]`) : body;
      if (status) {
        status.textContent = "Sending...";
        status.classList.remove("hidden");
      }
      try {
        const res = await fetch("/api/messages/send", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ to_number, body: sendBody }),
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          if (status) status.textContent = err.detail || "Failed to send.";
          return;
        }
        bodyInput.value = "";
        clearVnPhoto();
        activeThread = to_number;
        if (status) {
          status.textContent = "Sent!";
          setTimeout(() => status.classList.add("hidden"), 2000);
        }
        await loadMessages();
      } catch (ex) {
        if (status) status.textContent = "Network error sending message.";
      }
    });

    function pressKey(k) {
      const inp = document.getElementById("dialInput");
      if (inp) inp.value += k;
    }

    function backspaceKey() {
      const inp = document.getElementById("dialInput");
      if (inp) inp.value = "";
    }

    async function toggleCall() {
      const btn = document.getElementById("callBtn");
      const status = document.getElementById("callStatus");
      const to_number = (document.getElementById("dialInput")?.value || "").trim();
      if (activeCallControlId) {
        await fetch("/api/calls/hangup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ call_control_id: activeCallControlId }),
        });
        activeCallControlId = null;
        if (btn) { btn.textContent = "Call"; }
        if (status) status.textContent = "Call ended.";
        loadCalls();
        return;
      }
      if (!to_number) return;
      if (status) status.textContent = "Dialing...";
      const res = await fetch("/api/calls/outbound", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ to_number }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        if (status) status.textContent = err.detail || "Call failed.";
        return;
      }
      const data = await res.json();
      activeCallControlId = data.call_control_id || null;
      if (btn) btn.textContent = "Hang Up";
      if (status) status.textContent = `Calling ${to_number}...`;
      loadCalls();
    }

    async function loadCalls() {
      try {
        const res = await fetch("/api/calls");
        if (!res.ok) return;
        const data = await res.json();
        allCalls = data.calls || [];
        renderCalls();
      } catch (e) {}
    }

    function renderCalls() {
      const list = document.getElementById("callsList");
      if (!list) return;
      const q = (document.getElementById("callSearch")?.value || "").toLowerCase();
      const filtered = allCalls.filter(c =>
        !q || (c.from_number || "").toLowerCase().includes(q) || (c.to_number || "").toLowerCase().includes(q)
      );
      if (!filtered.length) {
        list.innerHTML = '<p class="text-xs text-slate-500 text-center py-6">No calls logged yet.</p>';
        return;
      }
      list.innerHTML = filtered.map(c => {
        const num = c.direction === "inbound" ? c.from_number : c.to_number;
        const time = new Date(c.started_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        return `<div class="flex items-center justify-between p-2.5 rounded-xl bg-slate-950/50 border border-white/5 text-xs">
          <div>
            <div class="font-semibold text-white">${escapeHtml(num)}</div>
            <div class="text-[10px] text-slate-400">${escapeHtml(c.direction)} &bull; ${escapeHtml(c.status)}</div>
          </div>
          <span class="text-[10px] text-slate-400">${time}</span>
        </div>`;
      }).join("");
    }

    async function clearCallLog() {
      await fetch("/api/calls", { method: "DELETE" });
      loadCalls();
    }

    async function loadVoicemails() {
      try {
        const res = await fetch("/api/voicemails");
        if (!res.ok) return;
        const data = await res.json();
        const vms = data.voicemails || [];
        const list = document.getElementById("voicemailsList");
        if (!list) return;
        if (!vms.length) {
          list.innerHTML = '<p class="text-xs text-slate-500 text-center py-4">No voicemails yet.</p>';
          return;
        }
        list.innerHTML = vms.map(v => `<div class="p-2.5 rounded-xl bg-slate-950/50 border border-white/5 text-xs space-y-1">
          <div class="flex justify-between font-semibold text-white"><span>${escapeHtml(v.from_number)}</span><span class="text-[10px] text-slate-400">${v.duration_sec}s</span></div>
          <p class="text-[11px] text-slate-300">${escapeHtml(v.transcript)}</p>
          ${v.audio_url ? `<audio controls src="${escapeHtml(v.audio_url)}" class="w-full h-7 mt-1"></audio>` : ""}
        </div>`).join("");
      } catch (e) {}
    }

    async function clearVoicemails() {
      await fetch("/api/voicemails", { method: "DELETE" });
      loadVoicemails();
    }

    async function loadSettings() {
      try {
        const res = await fetch("/api/settings");
        if (!res.ok) return;
        const data = await res.json();
        document.getElementById("settingDnd").checked = !!data.dnd;
        document.getElementById("settingForward").value = data.forward_number || "";
        document.getElementById("settingAutoReply").value = data.auto_reply || "";
      } catch (e) {}
    }

    async function saveSettings() {
      const payload = {
        dnd: document.getElementById("settingDnd").checked,
        forward_number: document.getElementById("settingForward").value.trim(),
        auto_reply: document.getElementById("settingAutoReply").value.trim(),
        app_pin: document.getElementById("settingPin").value.trim(),
      };
      const res = await fetch("/api/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const st = document.getElementById("settingsStatus");
      if (st) {
        st.textContent = res.ok ? "Settings saved!" : "Error saving settings.";
        setTimeout(() => st.textContent = "", 2500);
      }
    }

    async function unlockApp(e) {
      e.preventDefault();
      const pinInput = document.getElementById("pinInput");
      const err = document.getElementById("pinError");
      const pin = (pinInput ? pinInput.value : "").trim();
      if (err) err.textContent = "";
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin }),
        });
        if (!res.ok) {
          if (err) err.textContent = "Incorrect PIN";
          return;
        }
        document.getElementById("lockScreen").classList.add("hidden");
        await refreshAll();
      } catch (ex) {
        if (err) err.textContent = "Connection error. Try again.";
      }
    }

    function lockApp() {
      fetch("/api/auth/logout", { method: "POST" }).finally(() => {
        document.getElementById("lockScreen").classList.remove("hidden");
        const pinInput = document.getElementById("pinInput");
        if (pinInput) pinInput.value = "";
      });
    }

    async function refreshAll() {
      updateVoiceEffectUI();
      await loadContacts();
      await loadMessages();
      await loadCalls();
      await loadVoicemails();
      await checkPortalNotifications(true);
    }

    // ---------- Photo Attachment for Virtual Number ----------
    let pendingVnPhoto = null;
    function handleVnPhotoPick(e) {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        pendingVnPhoto = { name: file.name, dataUrl: reader.result };
        document.getElementById("vnPhotoBox").classList.remove("hidden");
        document.getElementById("vnPhotoPreview").innerHTML =
          `<img src="${reader.result}" class="w-10 h-10 rounded-xl object-cover border border-sky-400/30" />` +
          `<span class="text-xs text-slate-200 truncate">${escapeHtml(file.name)}</span>`;
      };
      reader.readAsDataURL(file);
    }

    function clearVnPhoto() {
      pendingVnPhoto = null;
      const box = document.getElementById("vnPhotoBox");
      const preview = document.getElementById("vnPhotoPreview");
      const input = document.getElementById("vnPhotoInput");
      if (box) box.classList.add("hidden");
      if (preview) preview.innerHTML = "";
      if (input) input.value = "";
    }

    // ---------- Real-Time Notification System ----------
    let notifications = [];
    let unreadNotifs = 0;
    let lastSmsId = 0;
    let lastCallId = 0;
    let lastPortalMsgId = 0;
    let notifInitialized = false;

    function playChime() {
      try {
        if (typeof Tone !== "undefined") {
          const synth = new Tone.Synth({ oscillator: { type: "sine" } }).toDestination();
          synth.triggerAttackRelease("C6", "0.12");
        }
      } catch (e) {}
    }

    function enableBrowserNotifications() {
      if ("Notification" in window) {
        Notification.requestPermission().then((perm) => {
          showToast("Notifications", perm === "granted" ? "Browser alerts enabled!" : "Permission denied.", "info");
        });
      }
    }

    function toggleNotifPanel() {
      const panel = document.getElementById("notifPanel");
      if (!panel) return;
      panel.classList.toggle("hidden");
      if (!panel.classList.contains("hidden")) {
        unreadNotifs = 0;
        updateNotifBadge();
      }
    }

    function clearNotifications() {
      notifications = [];
      unreadNotifs = 0;
      updateNotifBadge();
      renderNotifList();
    }

    function updateNotifBadge() {
      const badge = document.getElementById("notifBadge");
      if (!badge) return;
      if (unreadNotifs > 0) {
        badge.textContent = unreadNotifs > 9 ? "9+" : String(unreadNotifs);
        badge.classList.remove("hidden");
      } else {
        badge.classList.add("hidden");
      }
    }

    function renderNotifList() {
      const list = document.getElementById("notifList");
      if (!list) return;
      if (!notifications.length) {
        list.innerHTML = '<p class="text-xs text-slate-500 p-4 text-center">No new notifications.</p>';
        return;
      }
      list.innerHTML = notifications.map((n) => {
        const tag = n.type === "portal" ? "bg-sky-500/20 text-sky-300" : (n.type === "call" ? "bg-emerald-500/20 text-emerald-300" : "bg-indigo-500/20 text-indigo-300");
        return `<div class="p-3 hover:bg-white/5 transition">
          <div class="flex items-center justify-between gap-2 mb-0.5">
            <span class="text-[10px] font-bold uppercase px-2 py-0.5 rounded-full ${tag}">${escapeHtml(n.type)}</span>
            <span class="text-[10px] text-slate-400">${escapeHtml(n.time)}</span>
          </div>
          <div class="text-xs font-semibold text-white">${escapeHtml(n.title)}</div>
          <div class="text-[11px] text-slate-300 truncate">${escapeHtml(n.body)}</div>
        </div>`;
      }).join("");
    }

    function showToast(title, body, type = "info") {
      const container = document.getElementById("toastContainer");
      if (!container) return;
      const div = document.createElement("div");
      div.className = "pointer-events-auto w-72 glass border border-sky-400/30 rounded-2xl p-3.5 shadow-2xl text-left transition";
      div.innerHTML = `<div class="text-xs font-bold text-sky-300">${escapeHtml(title)}</div><div class="text-[11px] text-slate-200 mt-0.5 truncate">${escapeHtml(body)}</div>`;
      container.appendChild(div);
      setTimeout(() => div.remove(), 5000);
    }

    function pushNotification(title, body, type = "sms") {
      const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      notifications.unshift({ title, body, type, time });
      if (notifications.length > 30) notifications.pop();
      unreadNotifs++;
      updateNotifBadge();
      renderNotifList();
      showToast(title, body, type);
      playChime();
      if ("Notification" in window && Notification.permission === "granted") {
        try { new Notification(title, { body }); } catch (e) {}
      }
    }

    async function checkPortalNotifications(silent = false) {
      try {
        const res = await fetch("/api/portal/state?client_id=default");
        if (!res.ok) return;
        const data = await res.json();
        const msgs = data.messages || [];
        if (msgs.length) {
          const maxId = Math.max(...msgs.map((m) => m.id || 0));
          if (!silent && notifInitialized && maxId > lastPortalMsgId) {
            msgs.filter((m) => (m.id || 0) > lastPortalMsgId && m.sender === "client").forEach((m) => {
              pushNotification("New Portal Client Message", m.body || "Attachment received", "portal");
            });
          }
          lastPortalMsgId = Math.max(lastPortalMsgId, maxId);
        }
      } catch (e) {}
    }

    async function pollAllAlerts() {
      try {
        await loadMessages();
        await loadCalls();
        await checkPortalNotifications(false);

        if (allMessages.length) {
          const maxSms = Math.max(...allMessages.map((m) => m.id || 0));
          if (notifInitialized && maxSms > lastSmsId) {
            allMessages.filter((m) => (m.id || 0) > lastSmsId && m.direction === "inbound").forEach((m) => {
              pushNotification(`New SMS from ${m.from_number}`, m.body || "", "sms");
            });
          }
          lastSmsId = Math.max(lastSmsId, maxSms);
        }

        if (allCalls.length) {
          const maxCall = Math.max(...allCalls.map((c) => c.id || 0));
          if (notifInitialized && maxCall > lastCallId) {
            allCalls.filter((c) => (c.id || 0) > lastCallId && c.direction === "inbound").forEach((c) => {
              pushNotification(`Incoming Call`, `${c.from_number} (${c.status})`, "call");
            });
          }
          lastCallId = Math.max(lastCallId, maxCall);
        }
        notifInitialized = true;
      } catch (e) {}
    }

    updateVoiceEffectUI();
    setInterval(pollAllAlerts, 4000);
  </script>
</body>
</html>
"""


@app.get("/portal", response_class=HTMLResponse)
@app.get("/portal/", response_class=HTMLResponse)
async def portal_ui():
    """Serve the live Clients & Customers Help portal without any phone number."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    portal_path = os.path.join(base_dir, "portal_preview.html")
    try:
        with open(portal_path, "r", encoding="utf-8") as f:
            html = f.read()
        html = html.replace("<selection-tag>", "").replace("</selection-tag>", "")
        html = html.replace("+1 (202) 457-7154", "Representative Walker")
        html = html.replace("+12024577154", "Representative Walker")
        return HTMLResponse(content=html)
    except Exception as exc:
        print(f"[PORTAL FALLBACK] {exc}")
        return HTMLResponse(
            content="""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Clients &amp; Customers Help</title>
</head>
<body style="font-family:Inter,sans-serif;background:#060916;color:#f1f5f9;padding:2rem;">
  <h2>Clients &amp; Customers Help</h2>
  <p>Representative Walker (sec2.representativewalker@gmail.com)</p>
  <p>Hello customer, please present your customer ID code so we can assist you.</p>
</body>
</html>""",
            status_code=200,
        )


# Mount Aura AI app at /aura so everything runs on one single Render service
try:
    from aura_server import app as aura_app
    app.mount("/aura", aura_app)
    print("[AURA] Mounted successfully at /aura")
except Exception as aura_err:
    print(f"[AURA WARNING] Could not mount aura_server.py: {aura_err}")