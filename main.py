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
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
TELNYX_API_KEY = os.getenv("TELNYX_API_KEY", "").strip()
TELNYX_FROM_NUMBER = os.getenv("TELNYX_FROM_NUMBER", "+12024577154").strip()

SESSION_COOKIE = "vn_session"
ACTIVE_SESSIONS: set[str] = set()

app = FastAPI(title="Virtual Number App")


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


@app.post("/api/auth/login")
async def login_with_pin(payload: LoginRequest, response: Response):
    """Verify the app PIN and issue an HttpOnly session cookie."""
    conn = get_connection()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = 'app_pin'").fetchone()
        saved_pin = row[0] if row else "1234"
    finally:
        conn.close()
    if payload.pin.strip() != saved_pin:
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
      <button onclick="lockApp()" class="px-2.5 py-1.5 rounded-xl text-amber-400 hover:bg-white/5 text-xs font-medium transition" title="Lock App">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
      </button>
    </div>
  </header>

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
        <input
          id="toNumber"
          type="text"
          value="+13235550100"
          placeholder="Recipient number (e.g. +13235550100)"
          class="w-full rounded-full bg-slate-950/70 border border-white/10 px-4 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500 transition"
          required
        />
        <div class="flex items-center gap-2">
          <input
            id="messageBody"
            type="text"
            maxlength="1600"
            placeholder="Message..."
            class="flex-1 rounded-full bg-slate-950/80 border border-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/15 transition"
            required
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

  <script>
    let allMessages = [];
    let allCalls = [];
    let activePeer = "";
    let contactsMap = {};
    let callTimer = null;
    let callSeconds = 0;
    let activeCallNumber = "";
    let activeCallControlId = "";
    let ringInterval = null;
    let audioCtx = null;

    // -------------------------------------------------------------------------
    // Real Voice Effects Studio (Tone.js True Pitch Shifting)
    // -------------------------------------------------------------------------
    let activeVoiceEffect = localStorage.getItem("voiceEffect") || "normal";
    let isPreviewing = false;
    let toneMic = null;
    let pitchNode = null;
    let toneNodes = [];

    const EFFECT_CONFIG = {
      normal:    { label: "Normal",         pitch: 0  },
      baby:      { label: "Baby",           pitch: 7  },
      military:  { label: "Military Radio", pitch: -1 },
      deep:      { label: "Deep Command",   pitch: -6 },
      telephone: { label: "Telephone",      pitch: 0  },
    };

    function updateVoiceEffectUI() {
      if (!EFFECT_CONFIG[activeVoiceEffect]) activeVoiceEffect = "normal";
      const cfg = EFFECT_CONFIG[activeVoiceEffect];
      document.querySelectorAll(".voice-fx-btn").forEach(btn => {
        const fx = btn.getAttribute("data-effect");
        if (fx === activeVoiceEffect) {
          btn.className = "voice-fx-btn py-2 px-2 rounded-xl border border-sky-500/60 bg-sky-500/20 text-white text-xs font-semibold transition";
        } else {
          btn.className = "voice-fx-btn py-2 px-2 rounded-xl border border-white/10 bg-white/5 hover:bg-white/10 text-slate-300 text-xs font-medium transition";
        }
      });
      const labelEl = document.getElementById("activeFxLabel");
      if (labelEl) labelEl.textContent = cfg.label;
      const slider = document.getElementById("pitchSlider");
      const pitchLabel = document.getElementById("pitchValueLabel");
      if (slider) slider.value = cfg.pitch;
      if (pitchLabel) pitchLabel.textContent = `${cfg.pitch > 0 ? "+" : ""}${cfg.pitch} semitones`;
    }

    function onPitchSliderChange(val) {
      const semitones = Number(val);
      const pitchLabel = document.getElementById("pitchValueLabel");
      if (pitchLabel) pitchLabel.textContent = `${semitones > 0 ? "+" : ""}${semitones} semitones`;
      if (pitchNode) pitchNode.pitch = semitones;
    }

    function selectVoiceEffect(effect) {
      activeVoiceEffect = EFFECT_CONFIG[effect] ? effect : "normal";
      localStorage.setItem("voiceEffect", activeVoiceEffect);
      updateVoiceEffectUI();
      if (isPreviewing) {
        rebuildVoiceChain();
      }
    }

    function disposeToneChain() {
      toneNodes.forEach(node => {
        try { node.disconnect(); node.dispose(); } catch (e) {}
      });
      toneNodes = [];
      pitchNode = null;
    }

    function rebuildVoiceChain() {
      disposeToneChain();
      if (!toneMic) return;

      const cfg = EFFECT_CONFIG[activeVoiceEffect] || EFFECT_CONFIG.normal;
      const slider = document.getElementById("pitchSlider");
      const semitones = slider ? Number(slider.value) : cfg.pitch;

      pitchNode = new Tone.PitchShift({
        pitch: semitones,
        windowSize: 0.08,
        delayTime: 0,
        feedback: 0,
      });

      const comp = new Tone.Compressor({ threshold: -20, ratio: 6 });
      toneNodes.push(pitchNode, comp);

      if (activeVoiceEffect === "military") {
        const hp = new Tone.Filter(520, "highpass");
        const lp = new Tone.Filter(2300, "lowpass");
        const dist = new Tone.Distortion(0.18);
        toneNodes.push(hp, lp, dist);
        toneMic.chain(pitchNode, hp, lp, dist, comp, Tone.Destination);
      } else if (activeVoiceEffect === "telephone") {
        const bp = new Tone.Filter({ frequency: 1250, type: "bandpass", Q: 0.9 });
        toneNodes.push(bp);
        toneMic.chain(pitchNode, bp, comp, Tone.Destination);
      } else if (activeVoiceEffect === "baby") {
        const eq = new Tone.EQ3({ low: -5, mid: 2, high: 4 });
        toneNodes.push(eq);
        toneMic.chain(pitchNode, eq, comp, Tone.Destination);
      } else if (activeVoiceEffect === "deep") {
        const eq = new Tone.EQ3({ low: 6, mid: 0, high: -4 });
        toneNodes.push(eq);
        toneMic.chain(pitchNode, eq, comp, Tone.Destination);
      } else {
        toneMic.chain(pitchNode, comp, Tone.Destination);
      }
    }

    async function toggleVoicePreview() {
      const btn = document.getElementById("micTestBtn");
      const status = document.getElementById("voiceFxStatus");
      const cfg = EFFECT_CONFIG[activeVoiceEffect] || EFFECT_CONFIG.normal;

      if (isPreviewing) {
        disposeToneChain();
        if (toneMic) {
          try { toneMic.close(); toneMic.dispose(); } catch (e) {}
          toneMic = null;
        }
        isPreviewing = false;
        btn.textContent = "Test Voice";
        btn.className = "px-3.5 py-1.5 rounded-full bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/30 text-sky-300 text-xs font-semibold transition";
        status.innerHTML = `Active preset: <span class="text-sky-300 font-semibold" id="activeFxLabel">${cfg.label}</span>`;
        return;
      }

      try {
        await Tone.start();
        toneMic = new Tone.UserMedia();
        await toneMic.open();
        isPreviewing = true;
        rebuildVoiceChain();
        btn.textContent = "Stop Test";
        btn.className = "px-3.5 py-1.5 rounded-full bg-rose-500/20 hover:bg-rose-500/30 border border-rose-400/40 text-rose-300 text-xs font-semibold transition";
        status.innerHTML = `<span class="text-emerald-400 font-semibold">Live pitch engine ON</span> (use headphones) • <span class="text-sky-300 font-semibold" id="activeFxLabel">${cfg.label}</span>`;
      } catch (err) {
        isPreviewing = false;
        status.innerHTML = `<span class="text-rose-400">Microphone permission denied.</span>`;
      }
    }

    const DTMF_FREQS = {
      "1": [697, 1209], "2": [697, 1336], "3": [697, 1477],
      "4": [770, 1209], "5": [770, 1336], "6": [770, 1477],
      "7": [852, 1209], "8": [852, 1336], "9": [852, 1477],
      "*": [941, 1209], "0": [941, 1336], "#": [941, 1477],
    };

    function playTonePair(f1, f2, durationSec = 0.14) {
      try {
        if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        if (audioCtx.state === "suspended") audioCtx.resume();
        const now = audioCtx.currentTime;
        const gain = audioCtx.createGain();
        gain.gain.setValueAtTime(0.08, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + durationSec);
        gain.connect(audioCtx.destination);

        [f1, f2].forEach(freq => {
          const osc = audioCtx.createOscillator();
          osc.type = "sine";
          osc.frequency.setValueAtTime(freq, now);
          osc.connect(gain);
          osc.start(now);
          osc.stop(now + durationSec);
        });
      } catch (e) {}
    }

    function playDtmf(key) {
      const pair = DTMF_FREQS[key];
      if (pair) playTonePair(pair[0], pair[1], 0.13);
    }

    function startRingtone() {
      stopRingtone();
      playTonePair(440, 480, 0.45);
      ringInterval = setInterval(() => playTonePair(440, 480, 0.45), 1400);
    }

    function stopRingtone() {
      if (ringInterval) {
        clearInterval(ringInterval);
        ringInterval = null;
      }
    }

    function escapeHtml(str) {
      return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
    }

    function getInitial(label) {
      const clean = String(label || "").replace(/[^a-zA-Z0-9]/g, "");
      return clean ? clean[0].toUpperCase() : "#";
    }

    async function unlockApp(e) {
      e.preventDefault();
      const pin = document.getElementById("pinInput").value.trim();
      const errEl = document.getElementById("pinError");
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin }),
        });
        if (!res.ok) throw new Error("Incorrect PIN");
        document.getElementById("lockScreen").classList.add("hidden");
        document.getElementById("pinInput").value = "";
        errEl.textContent = "";
        refreshAll();
      } catch (err) {
        errEl.textContent = "Incorrect PIN.";
      }
    }

    async function lockApp() {
      stopRingtone();
      try { await fetch("/api/auth/logout", { method: "POST" }); } catch (e) {}
      document.getElementById("lockScreen").classList.remove("hidden");
      document.getElementById("pinInput").focus();
    }

    function triggerIncomingCall() {
      const caller = document.getElementById("dialInput").value.trim() || "+13235550100";
      activeCallNumber = caller;
      document.getElementById("incomingCallerName").textContent = displayName(caller);
      document.getElementById("incomingCallerSub").textContent = caller;
      const modal = document.getElementById("incomingCallModal");
      modal.classList.remove("hidden");
      modal.classList.add("flex");
      startRingtone();
    }

    function closeIncomingModal() {
      stopRingtone();
      const modal = document.getElementById("incomingCallModal");
      modal.classList.add("hidden");
      modal.classList.remove("flex");
    }

    function answerIncomingCall() {
      closeIncomingModal();
      switchTab("dialpad");
      const btn = document.getElementById("callBtn");
      const status = document.getElementById("callStatus");
      callSeconds = 0;
      btn.textContent = "Hang Up";
      btn.className = "px-9 py-3.5 rounded-full bg-rose-600 hover:bg-rose-500 text-white font-semibold text-sm shadow-lg transition";
      status.textContent = `Connected (Inbound) • 00:00`;
      callTimer = setInterval(() => {
        callSeconds++;
        const m = String(Math.floor(callSeconds / 60)).padStart(2, "0");
        const s = String(callSeconds % 60).padStart(2, "0");
        status.textContent = `Connected (${displayName(activeCallNumber)}) • ${m}:${s}`;
      }, 1000);
    }

    async function declineIncomingCall() {
      closeIncomingModal();
      await fetch("/api/calls/log", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ to_number: activeCallNumber || "+13235550100", direction: "inbound", status: "missed", duration_sec: 0 }),
      });
      await loadCalls();
    }

    async function sendIncomingToVoicemail() {
      closeIncomingModal();
      const caller = activeCallNumber || "+13235550100";
      await fetch("/api/calls/log", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ to_number: caller, direction: "inbound", status: "voicemail", duration_sec: 14 }),
      });
      await fetch("/api/voicemails", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ from_number: caller, duration_sec: 14, transcript: "Hey! Sorry I missed you, call me back when you're free." }),
      });
      await loadCalls();
      await loadVoicemails();
    }

    async function loadVoicemails() {
      const list = document.getElementById("voicemailsList");
      try {
        const res = await fetch("/api/voicemails");
        if (res.status === 401) return;
        const data = await res.json();
        const vms = data.voicemails || [];
        if (vms.length === 0) {
          list.innerHTML = '<p class="text-xs text-slate-500 text-center py-4">No voicemails yet.</p>';
          return;
        }
        list.innerHTML = vms.map(v => {
          const time = new Date(v.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
          const audioPlayer = v.audio_url
            ? `<audio controls class="w-full h-8 mt-1.5" src="${escapeHtml(v.audio_url)}"></audio>`
            : "";
          return `
            <div class="p-3 rounded-2xl bg-slate-950/60 border border-white/5 space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-amber-300">${escapeHtml(displayName(v.from_number))}</span>
                <span class="text-[10px] text-slate-500">${time} &bull; ${v.duration_sec}s</span>
              </div>
              <p class="text-xs text-slate-300 leading-relaxed">${escapeHtml(v.transcript)}</p>
              ${audioPlayer}
            </div>
          `;
        }).join("");
      } catch (err) {
        list.innerHTML = '<p class="text-xs text-rose-400 text-center py-4">Failed to load voicemails.</p>';
      }
    }

    async function clearVoicemails() {
      await fetch("/api/voicemails", { method: "DELETE" });
      await loadVoicemails();
    }

    function displayName(num) {
      return contactsMap[num] ? `${contactsMap[num]}` : num;
    }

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

    function getPeer(m) {
      return m.direction === "outbound" ? m.to_number : m.from_number;
    }

    async function loadContacts() {
      try {
        const res = await fetch("/api/contacts");
        if (res.status === 401) return;
        const data = await res.json();
        contactsMap = {};
        for (const c of (data.contacts || [])) {
          contactsMap[c.phone_number] = c.name;
        }
      } catch (err) {
        contactsMap = {};
      }
    }

    async function promptSaveContact() {
      if (!activePeer) return;
      const current = contactsMap[activePeer] || "";
      const name = prompt(`Save a name for ${activePeer}:`, current);
      if (!name || !name.trim()) return;
      await fetch("/api/contacts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone_number: activePeer, name: name.trim() }),
      });
      await loadContacts();
      renderThreads();
      renderMessages();
      renderCalls();
    }

    async function deleteActiveThread() {
      if (!activePeer) return;
      if (!confirm(`Delete all messages with ${displayName(activePeer)}?`)) return;
      await fetch(`/api/threads/${encodeURIComponent(activePeer)}`, { method: "DELETE" });
      activePeer = "";
      await loadMessages();
    }

    function renderThreads() {
      const list = document.getElementById("threadsList");
      const query = (document.getElementById("threadSearch")?.value || "").trim().toLowerCase();
      const map = new Map();
      for (const m of allMessages) {
        const peer = getPeer(m);
        if (!map.has(peer)) map.set(peer, m);
      }

      if (map.size === 0) {
        list.innerHTML = '<p class="text-xs text-slate-500 p-4 text-center">No threads yet.</p>';
        return;
      }

      if (!activePeer || !map.has(activePeer)) {
        activePeer = map.keys().next().value;
      }

      const entries = Array.from(map.entries()).filter(([peer, last]) => {
        if (!query) return true;
        const name = (contactsMap[peer] || "").toLowerCase();
        const bodyMatch = allMessages.some(m => getPeer(m) === peer && m.body.toLowerCase().includes(query));
        return peer.toLowerCase().includes(query) || name.includes(query) || bodyMatch;
      });

      if (entries.length === 0) {
        list.innerHTML = '<p class="text-xs text-slate-500 p-4 text-center">No matching threads.</p>';
        return;
      }

      list.innerHTML = entries.map(([peer, last]) => {
        const isActive = peer === activePeer;
        const bg = isActive ? "bg-sky-500/15 border-l-2 border-sky-400" : "hover:bg-white/5";
        const time = new Date(last.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        const label = contactsMap[peer] ? `${contactsMap[peer]}` : peer;
        const initial = getInitial(label);
        return `
          <button onclick="selectThread('${escapeHtml(peer)}')" class="w-full text-left p-3.5 flex items-center gap-3 transition ${bg}">
            <div class="w-9 h-9 rounded-full bg-gradient-to-br from-slate-700 to-slate-800 border border-white/10 flex items-center justify-center text-xs font-bold text-slate-200 shrink-0">${escapeHtml(initial)}</div>
            <div class="flex-1 min-w-0">
              <div class="flex items-center justify-between gap-2">
                <span class="text-xs sm:text-sm font-semibold text-white truncate">${escapeHtml(label)}</span>
                <span class="text-[10px] text-slate-400 shrink-0">${time}</span>
              </div>
              <p class="text-xs text-slate-400 truncate mt-0.5">${escapeHtml(last.body)}</p>
            </div>
          </button>
        `;
      }).join("");
    }

    function renderMessages() {
      const container = document.getElementById("messages");
      const title = document.getElementById("activeThreadTitle");
      const avatar = document.getElementById("activeAvatar");
      const count = document.getElementById("activeThreadCount");
      const renameBtn = document.getElementById("renameBtn");
      const deleteBtn = document.getElementById("deleteThreadBtn");
      const toInput = document.getElementById("toNumber");
      if (document.activeElement !== toInput && !toInput.value.trim()) {
        toInput.value = activePeer || "";
      }

      const threadMsgs = allMessages
        .filter(m => getPeer(m) === activePeer)
        .slice()
        .reverse();

      if (activePeer) {
        const display = contactsMap[activePeer] ? `${contactsMap[activePeer]} (${activePeer})` : activePeer;
        title.textContent = display;
        avatar.textContent = getInitial(contactsMap[activePeer] || activePeer);
        renameBtn.classList.remove("hidden");
        deleteBtn.classList.remove("hidden");
      } else {
        title.textContent = "New Thread";
        avatar.textContent = "+";
        renameBtn.classList.add("hidden");
        deleteBtn.classList.add("hidden");
      }
      count.textContent = `${threadMsgs.length} message${threadMsgs.length === 1 ? "" : "s"}`;

      if (threadMsgs.length === 0) {
        container.innerHTML = '<p class="text-sm text-slate-400 text-center py-8">No messages in this thread yet. Send one below!</p>';
        return;
      }

      container.innerHTML = threadMsgs.map(m => {
        const isOut = m.direction === "outbound";
        const align = isOut ? "justify-end" : "justify-start";
        const bubble = isOut
          ? "bg-gradient-to-br from-sky-500 to-indigo-600 text-white rounded-3xl rounded-br-md shadow-lg shadow-sky-950/30"
          : "bg-slate-800/90 border border-white/10 text-slate-100 rounded-3xl rounded-bl-md shadow-md";
        const time = new Date(m.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

        return `
          <div class="flex ${align}">
            <div class="max-w-[78%] px-4 py-2.5 ${bubble}">
              <div class="text-sm leading-relaxed whitespace-pre-wrap">${escapeHtml(m.body)}</div>
              <div class="text-[10px] opacity-70 mt-1 text-right">${time}</div>
            </div>
          </div>
        `;
      }).join("");
      container.scrollTop = container.scrollHeight;
    }

    function selectThread(peer) {
      activePeer = peer;
      document.getElementById("toNumber").value = peer;
      renderThreads();
      renderMessages();
    }

    function startNewThread() {
      const num = document.getElementById("toNumber");
      activePeer = "";
      num.value = "";
      num.focus();
      renderThreads();
      renderMessages();
    }

    function handleAvatarClick() {
      if (activePeer) {
        promptSaveContact();
      } else {
        startNewThread();
      }
    }

    async function loadMessages() {
      try {
        const res = await fetch("/api/messages");
        if (res.status === 401) return;
        const data = await res.json();
        allMessages = data.messages || [];
        renderThreads();
        renderMessages();
      } catch (err) {
        document.getElementById("messages").innerHTML = '<p class="text-sm text-rose-400 text-center py-8">Failed to load messages.</p>';
      }
    }

    document.getElementById("sendForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const to_number = document.getElementById("toNumber").value.trim();
      const bodyInput = document.getElementById("messageBody");
      const status = document.getElementById("statusText");
      const body = bodyInput.value.trim();
      if (!to_number || !body) return;

      try {
        const res = await fetch("/api/messages/send", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ to_number, body }),
        });
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.detail || `Send failed (${res.status})`);
        }
        activePeer = to_number;
        bodyInput.value = "";
        status.textContent = "Sent!";
        status.className = "text-[11px] text-emerald-400 px-2";
        await loadMessages();
      } catch (err) {
        status.textContent = err.message || "Error sending message.";
        status.className = "text-[11px] text-rose-400 px-2";
      }
    });

    function pressKey(k) {
      playDtmf(k);
      document.getElementById("dialInput").value += k;
    }

    function backspaceKey() {
      const el = document.getElementById("dialInput");
      el.value = el.value.slice(0, -1);
    }

    async function toggleCall() {
      const btn = document.getElementById("callBtn");
      const status = document.getElementById("callStatus");
      const num = document.getElementById("dialInput").value.trim();

      if (!callTimer) {
        if (!num) return;
        status.textContent = `Dialing ${num} via Telnyx...`;
        try {
          const res = await fetch("/api/calls/outbound", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ to_number: num }),
          });
          if (!res.ok) {
            const errData = await res.json().catch(() => ({}));
            throw new Error(errData.detail || `Call failed (${res.status})`);
          }
          const callData = await res.json().catch(() => ({}));
          activeCallControlId = callData.call_control_id || "";
          playTonePair(440, 480, 0.25);
          activeCallNumber = num;
          callSeconds = 0;
          btn.textContent = "Hang Up";
          btn.className = "px-9 py-3.5 rounded-full bg-rose-600 hover:bg-rose-500 text-white font-semibold text-sm shadow-lg transition";
          status.textContent = `Calling ${num}... 00:00`;
          callTimer = setInterval(() => {
            callSeconds++;
            const m = String(Math.floor(callSeconds / 60)).padStart(2, "0");
            const s = String(callSeconds % 60).padStart(2, "0");
            status.textContent = `In Call (${activeCallNumber}) • ${m}:${s}`;
          }, 1000);
          await loadCalls();
        } catch (err) {
          status.textContent = err.message || "Call failed to start.";
          status.className = "text-center text-xs font-medium text-rose-400 mt-2.5 h-4";
        }
      } else {
        clearInterval(callTimer);
        callTimer = null;
        const duration = callSeconds;
        if (activeCallControlId) {
          fetch("/api/calls/hangup", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ call_control_id: activeCallControlId }),
          }).catch(() => {});
          activeCallControlId = "";
        }
        btn.textContent = "Call";
        btn.className = "px-9 py-3.5 rounded-full bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-white font-semibold text-sm shadow-lg shadow-emerald-900/30 transition";
        status.textContent = `Call ended (${duration}s)`;
        status.className = "text-center text-xs font-medium text-emerald-400 mt-2.5 h-4";

        await fetch("/api/calls/log", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            to_number: activeCallNumber,
            direction: "outbound",
            status: "completed",
            duration_sec: duration,
          }),
        });
        await loadCalls();
      }
    }

    function renderCalls() {
      const list = document.getElementById("callsList");
      const query = (document.getElementById("callSearch")?.value || "").trim().toLowerCase();
      const filtered = allCalls.filter(c => {
        if (!query) return true;
        const name = (contactsMap[c.to_number] || "").toLowerCase();
        return (
          c.to_number.toLowerCase().includes(query) ||
          name.includes(query) ||
          c.direction.toLowerCase().includes(query) ||
          c.status.toLowerCase().includes(query)
        );
      });

      if (filtered.length === 0) {
        list.innerHTML = '<p class="text-xs text-slate-500 text-center py-6">No matching calls.</p>';
        return;
      }

      list.innerHTML = filtered.map(c => {
        const time = new Date(c.started_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        const peer = c.direction === "inbound" ? c.from_number : c.to_number;
        const label = contactsMap[peer] ? `${contactsMap[peer]} (${peer})` : peer;
        return `
          <div class="p-3 rounded-2xl bg-slate-950/60 border border-white/5 flex items-center justify-between">
            <div>
              <div class="text-sm font-semibold text-white">${escapeHtml(label)}</div>
              <div class="text-[11px] text-slate-400 capitalize">${escapeHtml(c.direction)} &bull; ${escapeHtml(c.status)} &bull; ${c.duration_sec}s</div>
            </div>
            <div class="text-xs text-slate-500">${time}</div>
          </div>
        `;
      }).join("");
    }

    async function loadCalls() {
      const list = document.getElementById("callsList");
      try {
        const res = await fetch("/api/calls");
        if (res.status === 401) return;
        const data = await res.json();
        allCalls = data.calls || [];
        renderCalls();
      } catch (err) {
        list.innerHTML = '<p class="text-xs text-rose-400 text-center py-6">Failed to load calls.</p>';
      }
    }

    async function clearCallLog() {
      if (!confirm("Clear all call logs?")) return;
      await fetch("/api/calls", { method: "DELETE" });
      await loadCalls();
    }

    async function loadSettings() {
      try {
        const res = await fetch("/api/settings");
        if (res.status === 401) return;
        const data = await res.json();
        document.getElementById("settingDnd").checked = !!data.dnd;
        document.getElementById("settingForward").value = data.forward_number || "";
        document.getElementById("settingAutoReply").value = data.auto_reply || "";
        document.getElementById("settingPin").value = data.app_pin || "1234";
        document.getElementById("settingsStatus").textContent = "";
      } catch (err) {
        document.getElementById("settingsStatus").textContent = "Failed to load settings.";
      }
    }

    async function saveSettings() {
      const status = document.getElementById("settingsStatus");
      try {
        await fetch("/api/settings", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            dnd: document.getElementById("settingDnd").checked,
            forward_number: document.getElementById("settingForward").value,
            auto_reply: document.getElementById("settingAutoReply").value,
            app_pin: document.getElementById("settingPin").value,
          }),
        });
        status.textContent = "Settings saved!";
      } catch (err) {
        status.textContent = "Error saving settings.";
      }
    }

    async function refreshAll() {
      updateVoiceEffectUI();
      await loadContacts();
      await loadMessages();
      await loadCalls();
      await loadVoicemails();
    }

    updateVoiceEffectUI();
    setInterval(loadMessages, 4000);
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def inbox_ui():
    """Serve the Visual Inbox web app."""
    return HTMLResponse(content=INBOX_HTML)


# ------------------------------------------------------------------------------
# Clients & Customers Help Portal (Live API + /portal Web UI)
# ------------------------------------------------------------------------------
PORTAL_SESSION_COOKIE = "portal_session"
PORTAL_SESSIONS: set[str] = set()


class PortalLoginRequest(BaseModel):
    code: str


class PortalMessageRequest(BaseModel):
    client_id: str = "default-client"
    sender: str = "client"
    body: str


class PortalAmountRequest(BaseModel):
    amount: str


class PortalCodeRequest(BaseModel):
    code: str


def _get_portal_setting(key: str, default: str) -> str:
    conn = get_connection()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row[0] if row and row[0] else default
    finally:
        conn.close()


@app.post("/api/portal/login")
async def portal_login(payload: PortalLoginRequest, response: Response):
    """Verify the shared portal access code and issue a session cookie."""
    saved_code = _get_portal_setting("portal_access_code", "HELP2027").strip().upper()
    if payload.code.strip().upper() != saved_code:
        raise HTTPException(status_code=401, detail="Invalid access code.")
    token = secrets.token_urlsafe(32)
    PORTAL_SESSIONS.add(token)
    response.set_cookie(
        key=PORTAL_SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    return {"status": "ok"}


@app.post("/api/portal/logout")
async def portal_logout(request: Request, response: Response):
    """Clear the portal session cookie."""
    token = request.cookies.get(PORTAL_SESSION_COOKIE, "")
    PORTAL_SESSIONS.discard(token)
    response.delete_cookie(PORTAL_SESSION_COOKIE)
    return {"status": "logged_out"}


@app.get("/api/portal/state")
async def portal_state(client_id: str = "default-client"):
    """Return pending withdrawal amount and messages for the portal."""
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT id, client_id, sender, body, created_at FROM portal_messages WHERE client_id = ? ORDER BY id ASC LIMIT 200",
            (client_id,),
        ).fetchall()
        amount_row = conn.execute(
            "SELECT value FROM settings WHERE key = 'portal_pending_amount'"
        ).fetchone()
        return {
            "pending_amount": amount_row[0] if amount_row and amount_row[0] else "$0.00",
            "messages": [dict(r) for r in rows],
        }
    finally:
        conn.close()


@app.post("/api/portal/messages")
async def portal_send_message(payload: PortalMessageRequest):
    """Save a new client or agent message to the portal database."""
    body_text = payload.body.strip()
    if not body_text:
        raise HTTPException(status_code=400, detail="Message body is required.")
    sender = payload.sender.strip().lower()
    if sender not in ("client", "agent"):
        sender = "client"
    created_at = datetime.now(timezone.utc).isoformat()
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO portal_messages (client_id, sender, body, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (payload.client_id.strip() or "default-client", sender, body_text, created_at),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "sent", "sender": sender, "body": body_text, "created_at": created_at}


@app.post("/api/portal/amount", dependencies=[Depends(require_auth)])
async def portal_update_amount(payload: PortalAmountRequest):
    """Update the pending withdrawal amount (requires admin PIN session)."""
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
async def portal_update_code(payload: PortalCodeRequest):
    """Update the shared portal access code (requires admin PIN session)."""
    code = payload.code.strip().upper()
    if not code:
        raise HTTPException(status_code=400, detail="Access code cannot be empty.")
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('portal_access_code', ?)",
            (code,),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "saved", "code": code}


PORTAL_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Clients &amp; Customers Help — Client Portal</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
    body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; }
    .ambient-bg {
      background:
        radial-gradient(circle at 12% 15%, rgba(14, 165, 233, 0.16), transparent 36%),
        radial-gradient(circle at 88% 12%, rgba(99, 102, 241, 0.16), transparent 38%),
        radial-gradient(circle at 50% 95%, rgba(16, 185, 129, 0.10), transparent 42%),
        #060916;
    }
    .glass {
      background: rgba(15, 23, 42, 0.72);
      backdrop-filter: blur(20px);
      -webkit-backdrop-filter: blur(20px);
    }
  </style>
</head>
<body class="ambient-bg text-slate-100 min-h-screen flex flex-col">
  <header class="border-b border-white/10 glass sticky top-0 z-30">
    <div class="max-w-5xl mx-auto px-4 sm:px-6 py-3 flex items-center justify-between gap-3">
      <div class="flex items-center gap-3">
        <div class="w-10 h-10 rounded-2xl bg-gradient-to-br from-sky-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-sky-900/30 shrink-0">
          <svg class="w-5 h-5 text-white" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z" />
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 12l8-4.5M12 12v9M12 12L4 7.5" />
          </svg>
        </div>
        <div>
          <h1 class="text-sm sm:text-base font-bold text-white tracking-tight">Clients &amp; Customers Help</h1>
          <p class="text-[11px] text-slate-400">Private Client Support Portal</p>
        </div>
      </div>
      <div class="flex items-center gap-1 bg-slate-950/70 p-1 rounded-2xl border border-white/10">
        <button id="btnLogin" onclick="showView('login')" class="px-3 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-xs font-semibold transition">Login</button>
        <button id="btnChat" onclick="showView('chat')" class="px-3 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition">Client Chat</button>
      </div>
    </div>
  </header>

  <main class="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-6 py-6 flex flex-col">
    <!-- LOGIN -->
    <section id="loginView" class="flex-1 flex items-center justify-center py-6">
      <div class="w-full max-w-md glass border border-white/10 rounded-[2rem] p-7 sm:p-8 shadow-2xl space-y-6">
        <div class="text-center space-y-2">
          <h2 class="text-xl font-bold text-white">Clients &amp; Customers Help</h2>
          <p class="text-xs text-slate-400">Enter the shared access code provided by your support representative.</p>
        </div>
        <form onsubmit="submitAccessCode(event)" class="space-y-4">
          <input id="codeInput" type="text" placeholder="Access code" class="w-full text-center tracking-[0.2em] uppercase font-semibold rounded-xl bg-slate-950/70 border border-white/10 px-4 py-3 text-base text-white placeholder-slate-500 focus:outline-none focus:border-sky-500" required />
          <button type="submit" class="w-full py-3 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg transition">Enter Portal</button>
          <p id="loginError" class="text-xs text-rose-400 text-center hidden">Invalid access code.</p>
        </form>
      </div>
    </section>

    <!-- CLIENT CHAT -->
    <section id="chatView" class="hidden flex-1 flex flex-col max-w-3xl w-full mx-auto">
      <div class="glass border border-white/10 rounded-[2rem] shadow-2xl flex flex-col overflow-hidden h-[580px]">
        <div class="px-5 py-4 border-b border-white/10 flex items-center justify-between bg-slate-950/40">
          <div class="flex items-center gap-3">
            <div class="w-10 h-10 rounded-full bg-slate-600/80 border border-white/20 flex items-center justify-center text-sm font-bold text-white">R</div>
            <div>
              <div class="text-sm font-semibold text-white">Representative Walker</div>
              <div class="text-[11px] text-slate-300 flex items-center gap-1.5">
                <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
                sec2.representativewalker@gmail.com
              </div>
            </div>
          </div>
          <button onclick="logoutPortal()" class="text-xs px-3 py-1.5 rounded-xl bg-white/5 hover:bg-white/10 text-slate-300 transition">Log Out</button>
        </div>

        <div class="px-5 py-3 border-b border-white/10 bg-amber-500/10 flex flex-wrap items-center justify-between gap-2">
          <div>
            <div class="text-[11px] uppercase tracking-wider font-semibold text-amber-300">Withdrawal Status</div>
            <div class="text-sm font-bold text-white mt-0.5">
              <span id="pendingAmount">$0.00</span>
              <span class="text-xs font-medium text-amber-200/90 ml-1">— Pending &amp; Ready for Withdrawal</span>
            </div>
          </div>
          <span class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-amber-500/20 border border-amber-400/30 text-[11px] font-semibold text-amber-300">
            Pending Withdrawal
          </span>
        </div>

        <div id="chatMessages" class="flex-1 overflow-y-auto p-5 space-y-3 bg-slate-950/20"></div>

        <form onsubmit="sendMsg(event)" class="p-4 border-t border-white/10 bg-slate-950/40 flex items-center gap-2.5">
          <input id="msgInput" type="text" placeholder="Type your message..." class="flex-1 rounded-full bg-slate-950/80 border border-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-500" required />
          <button type="submit" class="px-5 py-2.5 rounded-full bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-400 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg transition">Send</button>
        </form>
      </div>
    </section>
  </main>

  <script>
    function esc(s) {
      return String(s || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
    }
    function showView(v) {
      document.getElementById("loginView").classList.toggle("hidden", v !== "login");
      document.getElementById("chatView").classList.toggle("hidden", v !== "chat");
      document.getElementById("btnLogin").className = v === "login"
        ? "px-3 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-xs font-semibold transition"
        : "px-3 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition";
      document.getElementById("btnChat").className = v === "chat"
        ? "px-3 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-xs font-semibold transition"
        : "px-3 py-1.5 rounded-xl text-slate-300 hover:text-white text-xs font-medium transition";
    }
    async function submitAccessCode(e) {
      e.preventDefault();
      const code = document.getElementById("codeInput").value.trim();
      const err = document.getElementById("loginError");
      const res = await fetch("/api/portal/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      });
      if (!res.ok) { err.classList.remove("hidden"); return; }
      err.classList.add("hidden");
      document.getElementById("codeInput").value = "";
      showView("chat");
      loadPortalState();
    }
    async function logoutPortal() {
      await fetch("/api/portal/logout", { method: "POST" });
      showView("login");
    }
    async function loadPortalState() {
      const res = await fetch("/api/portal/state");
      if (!res.ok) return;
      const data = await res.json();
      document.getElementById("pendingAmount").textContent = data.pending_amount || "$0.00";
      const box = document.getElementById("chatMessages");
      const msgs = data.messages || [];
      if (!msgs.length) {
        box.innerHTML = '<p class="text-xs text-slate-400 text-center py-6">Welcome to Clients &amp; Customers Help! Send a message below to start.</p>';
        return;
      }
      box.innerHTML = msgs.map(m => {
        const isClient = m.sender === "client";
        const align = isClient ? "justify-end" : "justify-start";
        const bubble = isClient
          ? "bg-gradient-to-br from-sky-500 to-indigo-600 text-white rounded-3xl rounded-br-md"
          : "bg-slate-800/90 border border-white/10 text-slate-100 rounded-3xl rounded-bl-md";
        const time = new Date(m.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        return `<div class="flex ${align}"><div class="max-w-[80%] px-4 py-2.5 ${bubble} text-sm">${esc(m.body)}<div class="text-[10px] opacity-70 mt-1 text-right">${time}</div></div></div>`;
      }).join("");
      box.scrollTop = box.scrollHeight;
    }
    async function sendMsg(e) {
      e.preventDefault();
      const input = document.getElementById("msgInput");
      const body = input.value.trim();
      if (!body) return;
      await fetch("/api/portal/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender: "client", body }),
      });
      input.value = "";
      loadPortalState();
    }
    setInterval(loadPortalState, 4000);
  </script>
</body>
</html>
"""


@app.get("/portal", response_class=HTMLResponse)
async def portal_ui():
    """Serve the live Clients & Customers Help portal."""
    return HTMLResponse(content=PORTAL_HTML)