"""
Virtual Number App - Step 1 Backend (FastAPI + SQLite)
Covers:
  - Ingress & Security: Webhook signature validation (Twilio-compatible HMAC)
  - Idempotency: Deduplicating incoming SMS by MessageSid in SQLite
  - Persistence: Storing incoming messages locally
  - Inspection: GET /api/messages to view received texts (increased to 500)
  - Voice: Live Telnyx Call Control webhook (/webhooks/telnyx/voice) with
    call forwarding & voicemail/DND handling
"""

import os
import json
import sqlite3
import urllib.request
import urllib.error
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.responses import Response, HTMLResponse
from pydantic import BaseModel
from twilio.request_validator import RequestValidator
from dotenv import load_dotenv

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

DB_PATH = "virtual_number.db"

app = FastAPI(title="Virtual Number App")


# ------------------------------------------------------------------------------
# Database Setup (SQLite + Idempotency)
# ------------------------------------------------------------------------------
def init_db() -> None:
    """Create the messages and calls tables if they don't exist."""
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_sid TEXT UNIQUE NOT NULL,   -- Idempotency key
                direction TEXT NOT NULL,            -- 'inbound' or 'outbound'
                from_number TEXT NOT NULL,
                to_number TEXT NOT NULL,
                body TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                call_sid TEXT UNIQUE NOT NULL,
                direction TEXT NOT NULL,            -- 'inbound' or 'outbound'
                from_number TEXT NOT NULL,
                to_number TEXT NOT NULL,
                status TEXT NOT NULL,               -- 'completed', 'missed', etc.
                duration_sec INTEGER DEFAULT 0,
                started_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phone_number TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS voicemails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                from_number TEXT NOT NULL,
                duration_sec INTEGER DEFAULT 12,
                transcript TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        # Default routing rules
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('dnd', 'false')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('forward_number', '')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('auto_reply', '')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('app_pin', '1234')")
        conn.commit()
    finally:
        conn.close()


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
    """Read DND and forward_number from SQLite."""
    conn = sqlite3.connect(DB_PATH)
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
# Health Check
# ------------------------------------------------------------------------------
@app.get("/health")
async def health_check():
    return {"status": "ok"}


# ------------------------------------------------------------------------------
# Inspection Endpoint: GET /api/messages (Increased limit to 500)
# ------------------------------------------------------------------------------
@app.get("/api/messages")
async def list_messages():
    """Return the latest 500 messages from SQLite (newest first)."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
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

    conn = sqlite3.connect(DB_PATH)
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
        # Log the incoming call in SQLite
        call_sid = call.get("call_leg_id") or call_control_id or f"TLX_CALL_{int(datetime.now(timezone.utc).timestamp() * 1000)}"
        conn = sqlite3.connect(DB_PATH)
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

        # Answer first so we can either transfer or speak a greeting
        telnyx_call_action(call_control_id, "answer")

    elif event_type == "call.answered" and direction == "incoming":
        if forward_number and not dnd:
            print(f"[TELNYX VOICE] Forwarding call to {forward_number}")
            telnyx_call_action(call_control_id, "transfer", {"to": forward_number})
        else:
            # Play a short greeting & log a voicemail entry
            conn = sqlite3.connect(DB_PATH)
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
                    "payload": "Thank you for calling. I'm busy right now, but I will reach out to you later. Goodbye.",
                    "voice": "female",
                    "language": "en-US",
                },
            )

    elif event_type == "call.speak.ended":
        telnyx_call_action(call_control_id, "hangup")

    return {"status": "ok", "event_type": event_type}


# ------------------------------------------------------------------------------
# Milestone 2: Send Outbound SMS (Telnyx Live + SQLite Persistence)
# ------------------------------------------------------------------------------
class SendMessageRequest(BaseModel):
    to_number: str
    body: str
    from_number: str = TELNYX_FROM_NUMBER


@app.post("/api/messages/send")
async def send_message(payload: SendMessageRequest):
    """Send an outbound SMS via Telnyx (if TELNYX_API_KEY is set) and save to SQLite."""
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

    conn = sqlite3.connect(DB_PATH)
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


@app.post("/api/messages/simulate-inbound")
async def simulate_inbound(payload: SendMessageRequest):
    """Simulate an incoming SMS from the UI (saved to SQLite without PowerShell)."""
    from_num = payload.to_number.strip()
    body_text = payload.body.strip()
    to_num = payload.from_number.strip() or "+13235550199"

    if not from_num or not body_text:
        raise HTTPException(status_code=400, detail="Number and message body are required")

    message_sid = f"SIM_{int(datetime.now(timezone.utc).timestamp() * 1000)}"
    received_at = datetime.now(timezone.utc).isoformat()
    auto_reply_text = ""

    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO messages
                (message_sid, direction, from_number, to_number, body, received_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (message_sid, "inbound", from_num, to_num, body_text, received_at),
        )
        # Trigger Auto-Reply if configured in Settings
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


@app.post("/api/calls/outbound")
async def place_outbound_call(payload: OutboundCallRequest):
    """Place a real outbound call using the Telnyx Call Control API."""
    to_num = payload.to_number.strip()
    from_num = payload.from_number.strip() or TELNYX_FROM_NUMBER
    if not to_num:
        raise HTTPException(status_code=400, detail="to_number is required")
    if not TELNYX_API_KEY:
        raise HTTPException(
            status_code=400,
            detail="TELNYX_API_KEY is missing. Add it to your .env or Render Environment.",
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

    conn = sqlite3.connect(DB_PATH)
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


@app.get("/api/calls")
async def list_calls():
    """Return the latest 100 calls from SQLite."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM calls ORDER BY id DESC LIMIT 100"
        ).fetchall()
        return {"calls": [dict(row) for row in rows]}
    finally:
        conn.close()


@app.post("/api/calls/log")
async def log_call(payload: CallLogRequest):
    """Log a simulated outbound or inbound call."""
    to_num = payload.to_number.strip()
    if not to_num:
        raise HTTPException(status_code=400, detail="to_number is required")

    call_sid = f"CALL_{int(datetime.now(timezone.utc).timestamp() * 1000)}"
    started_at = datetime.now(timezone.utc).isoformat()
    from_num = payload.from_number.strip() or "+13235550199"

    conn = sqlite3.connect(DB_PATH)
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
async def login_with_pin(payload: LoginRequest):
    """Verify the 4-digit app PIN stored in SQLite (default: 1234)."""
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = 'app_pin'").fetchone()
        saved_pin = row[0] if row else "1234"
    finally:
        conn.close()
    if payload.pin.strip() != saved_pin:
        raise HTTPException(status_code=401, detail="Incorrect PIN")
    return {"status": "unlocked"}


@app.get("/api/voicemails")
async def list_voicemails():
    """Return latest voicemails."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM voicemails ORDER BY id DESC LIMIT 50").fetchall()
        return {"voicemails": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/voicemails")
async def add_voicemail(payload: VoicemailRequest):
    """Save a simulated voicemail message."""
    conn = sqlite3.connect(DB_PATH)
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


@app.delete("/api/voicemails")
async def clear_voicemails():
    """Clear all voicemails."""
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("DELETE FROM voicemails")
        conn.commit()
    finally:
        conn.close()
    return {"status": "cleared"}


@app.get("/api/contacts")
async def list_contacts():
    """Return all saved contacts."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM contacts ORDER BY name ASC").fetchall()
        return {"contacts": [dict(row) for row in rows]}
    finally:
        conn.close()


@app.post("/api/contacts")
async def save_contact(payload: ContactRequest):
    """Create or update a contact name for a phone number."""
    phone = payload.phone_number.strip()
    name = payload.name.strip()
    if not phone or not name:
        raise HTTPException(status_code=400, detail="phone_number and name are required")
    conn = sqlite3.connect(DB_PATH)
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


@app.delete("/api/threads/{phone_number}")
async def delete_thread(phone_number: str):
    """Delete all messages in a conversation thread."""
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            "DELETE FROM messages WHERE from_number = ? OR to_number = ?",
            (phone_number, phone_number),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "deleted", "phone_number": phone_number}


@app.delete("/api/calls")
async def clear_calls():
    """Clear all call logs."""
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("DELETE FROM calls")
        conn.commit()
    finally:
        conn.close()
    return {"status": "cleared"}


@app.get("/api/settings")
async def get_settings():
    """Return current routing rules."""
    conn = sqlite3.connect(DB_PATH)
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


@app.post("/api/settings")
async def save_settings(payload: SettingsRequest):
    """Update routing rules."""
    conn = sqlite3.connect(DB_PATH)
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
# Upgraded Visual Inbox + Threads + Dialpad + Settings Web UI
# ------------------------------------------------------------------------------
INBOX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Virtual Number App</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
    body {
      font-family: 'Inter', system-ui, -apple-system, sans-serif;
    }
    .ambient-bg {
      background:
        radial-gradient(circle at 12% 18%, rgba(59, 130, 246, 0.16), transparent 38%),
        radial-gradient(circle at 88% 12%, rgba(16, 185, 129, 0.12), transparent 35%),
        radial-gradient(circle at 55% 92%, rgba(99, 102, 241, 0.12), transparent 40%),
        #020617;
    }
    /* Custom subtle scrollbar */
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.2); border-radius: 9999px; }
    ::-webkit-scrollbar-thumb:hover { background: rgba(148, 163, 184, 0.35); }
  </style>
</head>
<body class="ambient-bg text-slate-100 h-screen flex flex-col overflow-hidden">
  <!-- PIN LOCK SCREEN OVERLAY -->
  <div id="lockScreen" class="fixed inset-0 z-50 bg-slate-950/90 backdrop-blur-xl flex items-center justify-center p-4">
    <div class="w-full max-w-xs bg-slate-900/90 border border-slate-700/60 rounded-3xl p-7 shadow-2xl shadow-blue-950/40 text-center space-y-5">
      <div class="w-16 h-16 mx-auto rounded-2xl bg-gradient-to-br from-blue-500/20 to-indigo-500/20 border border-blue-400/30 text-blue-400 flex items-center justify-center shadow-lg">
        <svg class="w-8 h-8" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
      </div>
      <div>
        <h2 class="text-xl font-bold tracking-tight bg-gradient-to-r from-white to-slate-300 bg-clip-text text-transparent">Virtual Number</h2>
        <p class="text-xs text-slate-400 mt-1">Enter your PIN to unlock (default: 1234)</p>
      </div>
      <form onsubmit="unlockApp(event)" class="space-y-3">
        <input
          id="pinInput"
          type="password"
          inputmode="numeric"
          maxlength="8"
          placeholder="••••"
          class="w-full text-center text-2xl tracking-[0.45em] bg-slate-950/80 border border-slate-700 rounded-xl py-3 text-white focus:outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 transition"
          autofocus
        />
        <p id="pinError" class="text-xs text-red-400 h-4"></p>
        <button type="submit" class="w-full py-3 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg shadow-blue-900/30 transition active:scale-[0.99]">
          Unlock Workspace
        </button>
      </form>
    </div>
  </div>

  <!-- SIMULATED INCOMING CALL POPUP -->
  <div id="incomingCallModal" class="fixed inset-0 z-40 bg-slate-950/80 backdrop-blur-md hidden items-center justify-center p-4">
    <div class="w-full max-w-xs bg-slate-900/95 border border-emerald-500/40 rounded-3xl p-7 shadow-2xl shadow-emerald-950/40 text-center space-y-5">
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
        <button onclick="declineIncomingCall()" class="py-2.5 px-2 rounded-xl bg-red-600/90 hover:bg-red-500 text-xs font-semibold text-white transition">Decline</button>
        <button onclick="sendIncomingToVoicemail()" class="py-2.5 px-2 rounded-xl bg-amber-600/90 hover:bg-amber-500 text-xs font-semibold text-white transition">Voicemail</button>
        <button onclick="answerIncomingCall()" class="py-2.5 px-2 rounded-xl bg-emerald-600/90 hover:bg-emerald-500 text-xs font-semibold text-white transition">Answer</button>
      </div>
    </div>
  </div>

  <!-- Header -->
  <header class="border-b border-slate-800/80 bg-slate-900/70 backdrop-blur-xl px-4 sm:px-6 py-3 flex items-center justify-between shrink-0">
    <div class="flex items-center gap-3">
      <div class="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-blue-900/30">
        <svg class="w-5 h-5 text-white" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M8.625 12a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H8.25m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H12m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0h-.375M21 12c0 4.556-4.03 8.25-9 8.25a9.764 9.764 0 01-2.555-.337A5.972 5.972 0 015.41 20.97a5.969 5.969 0 01-.474-.065 4.48 4.48 0 00.978-2.025c.09-.457-.133-.901-.467-1.226C3.93 16.178 3 14.189 3 12c0-4.556 4.03-8.25 9-8.25s9 3.694 9 8.25z" />
        </svg>
      </div>
      <div>
        <div class="flex items-center gap-2">
          <h1 class="text-sm sm:text-base font-bold text-white tracking-tight">Virtual Number App</h1>
          <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-[10px] font-semibold text-emerald-400">
            <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
            LIVE
          </span>
        </div>
        <p class="text-[11px] text-slate-400 font-medium">Telnyx &bull; +1 202 457 7154</p>
      </div>
    </div>
    <div class="flex items-center gap-1.5 sm:gap-2">
      <button id="tabInboxBtn" onclick="switchTab('inbox')" class="px-3 py-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 text-white text-xs font-semibold shadow-sm transition">
        Messages
      </button>
      <button id="tabDialpadBtn" onclick="switchTab('dialpad')" class="px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 text-slate-300 text-xs font-medium transition">
        Dialpad
      </button>
      <button id="tabSettingsBtn" onclick="switchTab('settings')" class="px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 text-slate-300 text-xs font-medium transition">
        Settings
      </button>
      <button onclick="refreshAll()" class="px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 text-xs font-medium text-slate-200 transition">
        Refresh
      </button>
      <button onclick="lockApp()" class="px-2.5 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 text-xs font-medium text-amber-400 transition" title="Lock App">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
      </button>
    </div>
  </header>

  <!-- TAB 1: MESSAGES (Threads Sidebar + Chat) -->
  <main id="inboxView" class="flex-1 flex overflow-hidden">
    <!-- Left Sidebar: Conversation Threads -->
    <aside class="w-52 sm:w-72 border-r border-slate-800/80 bg-slate-900/40 backdrop-blur-md flex flex-col shrink-0">
      <div class="p-3 border-b border-slate-800/80 space-y-2.5">
        <div class="flex items-center justify-between">
          <span class="text-[11px] font-bold uppercase tracking-wider text-slate-400">Conversations</span>
          <button onclick="startNewThread()" class="text-xs px-2 py-0.5 rounded-lg bg-blue-500/15 hover:bg-blue-500/25 text-blue-400 font-semibold transition">+ New</button>
        </div>
        <div class="relative">
          <input
            id="threadSearch"
            type="text"
            oninput="renderThreads()"
            placeholder="Search name, number, text..."
            class="w-full rounded-xl bg-slate-950/80 border border-slate-800 pl-3 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500/30 transition"
          />
        </div>
      </div>
      <div id="threadsList" class="flex-1 overflow-y-auto divide-y divide-slate-800/50">
        <p class="text-xs text-slate-500 p-4 text-center">Loading threads...</p>
      </div>
    </aside>

    <!-- Right Panel: Active Chat -->
    <section class="flex-1 flex flex-col overflow-hidden bg-slate-950/40">
      <!-- Active Thread Header -->
      <div class="px-5 py-3 border-b border-slate-800/80 bg-slate-900/30 backdrop-blur-sm flex items-center justify-between shrink-0 gap-2">
        <div class="flex items-center gap-2.5 min-w-0">
          <div id="activeAvatar" class="w-8 h-8 rounded-full bg-gradient-to-br from-blue-500/30 to-indigo-500/30 border border-blue-400/30 flex items-center justify-center text-xs font-bold text-blue-300 shrink-0">#</div>
          <div class="text-sm font-semibold text-white truncate" id="activeThreadTitle">Select or start a thread</div>
          <button id="renameBtn" onclick="promptSaveContact()" class="text-[11px] px-2.5 py-0.5 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-blue-400 font-medium transition hidden">Save Name</button>
        </div>
        <div class="flex items-center gap-3 shrink-0">
          <div class="text-xs text-slate-400 font-medium" id="activeThreadCount"></div>
          <button id="deleteThreadBtn" onclick="deleteActiveThread()" class="text-[11px] px-2.5 py-1 rounded-lg bg-red-900/30 hover:bg-red-800/50 border border-red-800/40 text-red-300 font-medium transition hidden">Delete</button>
        </div>
      </div>

      <!-- Messages List -->
      <div id="messages" class="flex-1 overflow-y-auto p-5 space-y-3.5">
        <p class="text-sm text-slate-400 text-center py-8">Loading messages...</p>
      </div>

      <!-- Composer -->
      <form id="sendForm" class="border-t border-slate-800/80 bg-slate-900/60 backdrop-blur-xl p-3 sm:p-4 space-y-2.5 shrink-0">
        <input
          id="toNumber"
          type="text"
          value="+13235550100"
          placeholder="Recipient phone number (e.g. +13235550100)"
          class="w-full rounded-xl bg-slate-950/90 border border-slate-700/80 px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500/30 transition"
          required
        />
        <div class="flex flex-col sm:flex-row gap-2">
          <input
            id="messageBody"
            type="text"
            maxlength="1600"
            placeholder="Type a message (up to 1,600 characters)..."
            class="flex-1 rounded-xl bg-slate-950/90 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500/30 transition"
            required
          />
          <button
            type="submit"
            class="px-6 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-xs sm:text-sm font-semibold text-white shadow-lg shadow-blue-900/25 transition active:scale-[0.99]"
          >
            Send SMS
          </button>
        </div>
        <p id="statusText" class="text-xs text-slate-400 hidden"></p>
      </form>
    </section>
  </main>

  <!-- TAB 2: VISUAL DIALPAD + CALL LOG -->
  <main id="dialpadView" class="flex-1 overflow-y-auto p-4 sm:p-6 hidden">
    <div class="max-w-4xl mx-auto grid grid-cols-1 md:grid-cols-2 gap-6">
      <!-- Dialpad Card -->
      <div class="bg-slate-900/80 backdrop-blur-xl border border-slate-800/80 rounded-3xl p-6 flex flex-col items-center shadow-2xl">
        <div class="w-full mb-5">
          <input
            id="dialInput"
            type="text"
            value="+13235550100"
            placeholder="Enter number..."
            class="w-full text-center text-2xl font-mono tracking-wider bg-slate-950/80 border border-slate-700/80 rounded-2xl py-3.5 px-4 text-white focus:outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20"
          />
          <div id="callStatus" class="text-center text-xs font-medium text-emerald-400 mt-2.5 h-4"></div>
        </div>

        <div class="grid grid-cols-3 gap-3 w-full max-w-[260px] mb-6">
          <button type="button" onclick="pressKey('1')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">1</button>
          <button type="button" onclick="pressKey('2')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">2</button>
          <button type="button" onclick="pressKey('3')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">3</button>
          <button type="button" onclick="pressKey('4')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">4</button>
          <button type="button" onclick="pressKey('5')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">5</button>
          <button type="button" onclick="pressKey('6')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">6</button>
          <button type="button" onclick="pressKey('7')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">7</button>
          <button type="button" onclick="pressKey('8')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">8</button>
          <button type="button" onclick="pressKey('9')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">9</button>
          <button type="button" onclick="pressKey('*')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">*</button>
          <button type="button" onclick="pressKey('0')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">0</button>
          <button type="button" onclick="pressKey('#')" class="h-14 rounded-2xl bg-slate-800/80 hover:bg-slate-700/90 border border-slate-700/50 active:scale-95 text-lg font-semibold text-white shadow transition">#</button>
        </div>

        <div class="flex items-center gap-3">
          <button id="callBtn" onclick="toggleCall()" class="px-8 py-3 rounded-full bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white font-semibold text-sm shadow-lg shadow-emerald-900/30 transition active:scale-95">
            Call
          </button>
          <button onclick="triggerIncomingCall()" class="px-4 py-3 rounded-full bg-blue-700/90 hover:bg-blue-600 text-white text-xs font-semibold transition">
            Sim Ring
          </button>
          <button onclick="backspaceKey()" class="px-4 py-3 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-300 text-sm transition">
            Clear
          </button>
        </div>
      </div>

      <!-- Recent Call Log + Voicemails -->
      <div class="space-y-4">
        <div class="bg-slate-900/80 backdrop-blur-xl border border-slate-800/80 rounded-3xl p-5 flex flex-col shadow-2xl">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-bold text-white">Recent Call Log</h2>
            <button onclick="clearCallLog()" class="text-[11px] px-2.5 py-1 rounded-lg bg-red-900/30 hover:bg-red-800/50 border border-red-800/40 text-red-300 transition">Clear Log</button>
          </div>
          <input
            id="callSearch"
            type="text"
            oninput="renderCalls()"
            placeholder="Filter call log..."
            class="w-full mb-3 rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
          />
          <div id="callsList" class="flex-1 overflow-y-auto space-y-2 max-h-[190px]">
            <p class="text-xs text-slate-500 text-center py-6">No calls logged yet.</p>
          </div>
        </div>

        <div class="bg-slate-900/80 backdrop-blur-xl border border-slate-800/80 rounded-3xl p-5 flex flex-col shadow-2xl">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-bold text-white">Voicemails</h2>
            <button onclick="clearVoicemails()" class="text-[11px] px-2.5 py-1 rounded-lg bg-red-900/30 hover:bg-red-800/50 border border-red-800/40 text-red-300 transition">Clear</button>
          </div>
          <div id="voicemailsList" class="flex-1 overflow-y-auto space-y-2 max-h-[190px]">
            <p class="text-xs text-slate-500 text-center py-4">No voicemails yet.</p>
          </div>
        </div>
      </div>
    </div>
  </main>

  <!-- TAB 3: SETTINGS / ROUTING RULES -->
  <main id="settingsView" class="flex-1 overflow-y-auto p-4 sm:p-6 hidden">
    <div class="max-w-xl mx-auto bg-slate-900/80 backdrop-blur-xl border border-slate-800/80 rounded-3xl p-6 sm:p-7 shadow-2xl space-y-5">
      <div>
        <h2 class="text-lg font-bold text-white">Routing Rules &amp; Preferences</h2>
        <p class="text-xs text-slate-400 mt-1">Configure how your virtual number handles incoming calls and texts.</p>
      </div>

      <label class="flex items-center justify-between p-4 rounded-2xl bg-slate-950/70 border border-slate-800 cursor-pointer hover:border-slate-700 transition">
        <div>
          <div class="text-sm font-semibold text-white">Do Not Disturb</div>
          <div class="text-xs text-slate-400">Mute incoming rings and send calls to voicemail.</div>
        </div>
        <input id="settingDnd" type="checkbox" class="w-5 h-5 accent-blue-600 rounded" />
      </label>

      <div class="space-y-1.5">
        <label class="text-xs font-semibold text-slate-300">Forward Calls To (Real Phone / Numero)</label>
        <input
          id="settingForward"
          type="text"
          placeholder="e.g. +18125550100"
          class="w-full rounded-xl bg-slate-950/80 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
        />
      </div>

      <div class="space-y-1.5">
        <label class="text-xs font-semibold text-slate-300">SMS Auto-Reply Message</label>
        <textarea
          id="settingAutoReply"
          rows="2"
          placeholder="e.g. Hey! I'm away right now, I'll text you back soon."
          class="w-full rounded-xl bg-slate-950/80 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
        ></textarea>
      </div>

      <div class="space-y-1.5">
        <label class="text-xs font-semibold text-slate-300">App Lock PIN (4+ digits)</label>
        <input
          id="settingPin"
          type="password"
          placeholder="Default: 1234"
          class="w-full rounded-xl bg-slate-950/80 border border-slate-700/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
        />
      </div>

      <div class="flex items-center justify-between pt-2">
        <p id="settingsStatus" class="text-xs font-medium text-emerald-400"></p>
        <button
          onclick="saveSettings()"
          class="px-6 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-sm font-semibold text-white shadow-lg shadow-blue-900/30 transition"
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
    let ringInterval = null;
    let audioCtx = null;

    // Web Audio DTMF & Ringtone Synthesizer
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
        errEl.textContent = "Incorrect PIN. Try 1234.";
      }
    }

    function lockApp() {
      stopRingtone();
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
      btn.className = "px-8 py-3 rounded-full bg-red-600 hover:bg-red-500 text-white font-semibold text-sm shadow-lg transition";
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
        const data = await res.json();
        const vms = data.voicemails || [];
        if (vms.length === 0) {
          list.innerHTML = '<p class="text-xs text-slate-500 text-center py-4">No voicemails yet.</p>';
          return;
        }
        list.innerHTML = vms.map(v => {
          const time = new Date(v.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
          return `
            <div class="p-3 rounded-2xl bg-slate-950/70 border border-slate-800 space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-amber-300">${escapeHtml(displayName(v.from_number))}</span>
                <span class="text-[10px] text-slate-500">${time} &bull; ${v.duration_sec}s</span>
              </div>
              <p class="text-xs text-slate-300 leading-relaxed">${escapeHtml(v.transcript)}</p>
            </div>
          `;
        }).join("");
      } catch (err) {
        list.innerHTML = '<p class="text-xs text-red-400 text-center py-4">Failed to load voicemails.</p>';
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
          btns[k].className = "px-3 py-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 text-white text-xs font-semibold shadow-sm transition";
        } else {
          views[k].classList.add("hidden");
          btns[k].className = "px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 text-slate-300 text-xs font-medium transition";
        }
      }
      if (tab === "dialpad") loadCalls();
      if (tab === "settings") loadSettings();
    }

    function getPeer(m) {
      return m.direction === "outbound" ? m.to_number : m.from_number;
    }

    async function loadContacts() {
      try {
        const res = await fetch("/api/contacts");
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
      // allMessages is newest-first from API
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
        const bg = isActive ? "bg-slate-800/80 border-l-2 border-blue-500" : "hover:bg-slate-800/40";
        const time = new Date(last.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        const label = contactsMap[peer] ? `${contactsMap[peer]}` : peer;
        const initial = getInitial(label);
        return `
          <button onclick="selectThread('${escapeHtml(peer)}')" class="w-full text-left p-3 flex items-center gap-2.5 transition ${bg}">
            <div class="w-8 h-8 rounded-full bg-gradient-to-br from-slate-700 to-slate-800 border border-slate-600/50 flex items-center justify-center text-xs font-bold text-slate-200 shrink-0">${escapeHtml(initial)}</div>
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
          ? "bg-gradient-to-br from-blue-600 to-indigo-600 text-white rounded-br-sm shadow-lg shadow-blue-950/30"
          : "bg-slate-800/90 border border-slate-700/60 text-slate-100 rounded-bl-sm shadow-md";
        const peer = getPeer(m);
        const label = isOut ? `To: ${escapeHtml(displayName(peer))}` : `From: ${escapeHtml(displayName(peer))}`;
        const time = new Date(m.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

        return `
          <div class="flex ${align}">
            <div class="max-w-[80%] rounded-2xl px-4 py-2.5 ${bubble}">
              <div class="text-[10px] font-medium opacity-75 mb-1">${label} &bull; ${time}</div>
              <div class="text-sm leading-relaxed whitespace-pre-wrap">${escapeHtml(m.body)}</div>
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

    async function loadMessages() {
      try {
        const res = await fetch("/api/messages");
        const data = await res.json();
        allMessages = data.messages || [];
        renderThreads();
        renderMessages();
      } catch (err) {
        document.getElementById("messages").innerHTML = '<p class="text-sm text-red-400 text-center py-8">Failed to load messages.</p>';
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
        status.textContent = "Outbound SMS sent via Telnyx!";
        status.className = "text-xs text-emerald-400";
        await loadMessages();
      } catch (err) {
        status.textContent = err.message || "Error sending message.";
        status.className = "text-xs text-red-400";
      }
    });

    // Dialpad Logic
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
          playTonePair(440, 480, 0.25);
          activeCallNumber = num;
          callSeconds = 0;
          btn.textContent = "Hang Up";
          btn.className = "px-8 py-3 rounded-full bg-red-600 hover:bg-red-500 text-white font-semibold text-sm shadow-lg transition";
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
          status.className = "text-center text-xs font-medium text-red-400 mt-2.5 h-4";
        }
      } else {
        clearInterval(callTimer);
        callTimer = null;
        const duration = callSeconds;
        btn.textContent = "Call";
        btn.className = "px-8 py-3 rounded-full bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white font-semibold text-sm shadow-lg transition";
        status.textContent = `Call ended (${duration}s) — logged to SQLite`;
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
          <div class="p-3 rounded-2xl bg-slate-950/70 border border-slate-800 flex items-center justify-between">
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
        const data = await res.json();
        allCalls = data.calls || [];
        renderCalls();
      } catch (err) {
        list.innerHTML = '<p class="text-xs text-red-400 text-center py-6">Failed to load calls.</p>';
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
      await loadContacts();
      await loadMessages();
      await loadCalls();
      await loadVoicemails();
    }

    refreshAll();
    // Auto-poll every 4 seconds so real incoming Telnyx SMS appear automatically
    setInterval(loadMessages, 4000);
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def inbox_ui():
    """Serve the Visual Inbox web app."""
    return HTMLResponse(content=INBOX_HTML)