import os
import base64
import json
import socket
from urllib.parse import urlparse
from datetime import datetime
from typing import Optional, List
from uuid import uuid4
from pathlib import Path
from fastapi import FastAPI, HTTPException, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from fastapi.responses import HTMLResponse
from openai import OpenAI
from supabase import create_client, Client
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Initialize Supabase client safely with fallback if env vars are missing/empty
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "").strip()
supabase: Optional[Client] = None
if SUPABASE_URL and SUPABASE_KEY:
    try:
        supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
    except Exception as init_err:
        print(f"Warning: Supabase client initialization failed: {init_err}")
        supabase = None

# --- MEMORY & LOCAL CONVERSATION BACKUP SETUP ---
MEMORY_DIR = Path("memory")
MEMORY_DIR.mkdir(exist_ok=True, parents=True)

LOCAL_CHATS_DIR = Path("aura_chats")
LOCAL_CHATS_DIR.mkdir(exist_ok=True, parents=True)

EVENTS_FILE = LOCAL_CHATS_DIR / "customer_events.json"


def load_mem(name: str) -> str:
    """Loads optional owner memory markdown files for Aura."""
    p = MEMORY_DIR / name
    return p.read_text(encoding="utf-8") if p.exists() else ""


def _local_chat_file(chat_id: str) -> Path:
    """Returns a sanitized local JSON file path for a conversation ID."""
    safe_id = "".join(ch for ch in chat_id if ch.isalnum() or ch in ("-", "_")) or str(uuid4())
    return LOCAL_CHATS_DIR / f"{safe_id}.json"


def save_conversation_local(chat_id: str, user_text: str, assistant_text: str) -> None:
    """Saves user and assistant messages locally so conversation history is always preserved."""
    p = _local_chat_file(chat_id)
    try:
        existing = json.loads(p.read_text(encoding="utf-8")) if p.exists() else []
        if not isinstance(existing, list):
            existing = []
    except Exception:
        existing = []
    now_iso = datetime.utcnow().isoformat()
    existing.append({"role": "user", "content": user_text, "created_at": now_iso})
    existing.append({"role": "assistant", "content": assistant_text, "created_at": now_iso})
    p.write_text(json.dumps(existing, indent=2), encoding="utf-8")


def list_local_conversations() -> List[dict]:
    """Lists locally saved conversations sorted by most recently modified first."""
    items = []
    for p in sorted(LOCAL_CHATS_DIR.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True):
        if p.name == "customer_events.json":
            continue
        try:
            msgs = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(msgs, list):
                continue
            first_user = next(
                (m.get("content") for m in msgs if isinstance(m, dict) and m.get("role") == "user" and m.get("content")),
                "Chat"
            )
            items.append({"id": p.stem, "name": str(first_user)[:35]})
        except Exception:
            continue
    return items


def get_local_conversation(chat_id: str) -> List[dict]:
    """Loads messages for a conversation from local JSON fallback storage."""
    p = _local_chat_file(chat_id)
    if not p.exists():
        return []
    try:
        msgs = json.loads(p.read_text(encoding="utf-8"))
        return [
            {"role": m.get("role", "assistant"), "content": m.get("content", "")}
            for m in msgs
            if isinstance(m, dict)
        ]
    except Exception:
        return []


def _load_customer_events() -> List[dict]:
    """Loads unified customer contact events from local JSON storage."""
    if not EVENTS_FILE.exists():
        return []
    try:
        data = json.loads(EVENTS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _record_customer_event(client_id: str, channel: str, direction: str, summary: str) -> dict:
    """Records a customer contact event across Portal, SMS, Calls, Receipts, and Docs."""
    events = _load_customer_events()
    entry = {
        "id": str(uuid4())[:8],
        "client_id": client_id,
        "channel": channel,
        "direction": direction,
        "summary": summary,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }
    events.insert(0, entry)
    EVENTS_FILE.write_text(json.dumps(events[:500], indent=2), encoding="utf-8")
    return entry


# Initialize FastAPI app with CORS enabled
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)


class ChatRequest(BaseModel):
    message: str
    chat_id: Optional[str] = None
    image_base64: Optional[str] = None
    model: str = "gemini"


class ChatSummary(BaseModel):
    id: str
    name: str


class ReceiptRequest(BaseModel):
    case_id: str = "CASE-4821"
    client_name: str = "Valued Client"
    amount: str = "$0.00"
    status: str = "In Review"
    notes: str = "Verified by Financial Department."


class DocRequest(BaseModel):
    doc_type: str = "summary"
    title: str = "Customer Support Document"
    case_id: str = "CASE-4821"
    details: str = ""


class CustomerEventRequest(BaseModel):
    client_id: str = "default"
    channel: str = "portal"
    direction: str = "inbound"
    summary: str


@app.post("/api/aura/generate-receipt")
async def generate_receipt(req: ReceiptRequest):
    """Generates a downloadable SVG support receipt for a case."""
    now_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    receipt_id = f"RCP-{uuid4().hex[:6].upper()}"
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="600" height="360" viewBox="0 0 600 360">
      <defs>
        <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#0f172a"/>
          <stop offset="100%" stop-color="#1e3a8a"/>
        </linearGradient>
      </defs>
      <rect width="600" height="360" rx="24" fill="url(#bg)"/>
      <rect x="24" y="24" width="552" height="312" rx="18" fill="none" stroke="#38bdf8" stroke-opacity="0.35" stroke-width="1.5"/>
      <text x="48" y="68" fill="#38bdf8" font-family="Inter, sans-serif" font-size="13" font-weight="700" letter-spacing="2">OFFICIAL CASE RECEIPT</text>
      <text x="48" y="102" fill="#ffffff" font-family="Inter, sans-serif" font-size="24" font-weight="800">{req.case_id}</text>
      <text x="552" y="68" fill="#94a3b8" font-family="Inter, sans-serif" font-size="12" text-anchor="end">{receipt_id}</text>
      <line x1="48" y1="126" x2="552" y2="126" stroke="#334155" stroke-width="1"/>
      <text x="48" y="160" fill="#94a3b8" font-family="Inter, sans-serif" font-size="12">Client</text>
      <text x="200" y="160" fill="#f8fafc" font-family="Inter, sans-serif" font-size="14" font-weight="600">{req.client_name}</text>
      <text x="48" y="196" fill="#94a3b8" font-family="Inter, sans-serif" font-size="12">Amount</text>
      <text x="200" y="196" fill="#fbbf24" font-family="Inter, sans-serif" font-size="18" font-weight="700">{req.amount}</text>
      <text x="48" y="232" fill="#94a3b8" font-family="Inter, sans-serif" font-size="12">Status</text>
      <text x="200" y="232" fill="#38bdf8" font-family="Inter, sans-serif" font-size="14" font-weight="600">{req.status}</text>
      <text x="48" y="268" fill="#94a3b8" font-family="Inter, sans-serif" font-size="12">Notes</text>
      <text x="200" y="268" fill="#e2e8f0" font-family="Inter, sans-serif" font-size="12">{req.notes[:52]}</text>
      <text x="48" y="312" fill="#64748b" font-family="Inter, sans-serif" font-size="11">Issued: {now_str} • Representative Walker</text>
    </svg>"""
    b64 = base64.b64encode(svg.encode("utf-8")).decode("utf-8")
    _record_customer_event(req.case_id, "receipt", "outbound", f"Generated receipt {receipt_id} for {req.amount} ({req.status})")
    return {
        "receipt_id": receipt_id,
        "issued_at": now_str,
        "svg_data_url": f"data:image/svg+xml;base64,{b64}",
    }


@app.post("/api/aura/generate-doc")
async def generate_doc(req: DocRequest):
    """Generates a structured support document or code artifact."""
    now_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    content = (
        f"# {req.title}\n\n"
        f"- **Case ID:** {req.case_id}\n"
        f"- **Document Type:** {req.doc_type}\n"
        f"- **Generated At:** {now_str}\n\n"
        f"## Details\n\n{req.details or 'No additional details provided.'}\n\n"
        f"---\n*Prepared by Aura Support Assistant for Representative Walker*"
    )
    _record_customer_event(req.case_id, "document", "outbound", f"Generated {req.doc_type}: {req.title}")
    return {"title": req.title, "content": content, "generated_at": now_str}


@app.get("/api/aura/customer-history")
async def get_customer_history(client_id: Optional[str] = None):
    """Returns unified customer contact events across Portal, SMS, Calls, Receipts, and Docs."""
    events = _load_customer_events()
    if client_id:
        events = [e for e in events if e.get("client_id") == client_id]
    return {"events": events[:100]}


@app.post("/api/aura/customer-history")
async def add_customer_event(req: CustomerEventRequest):
    """Logs a customer contact event from any channel."""
    entry = _record_customer_event(req.client_id, req.channel, req.direction, req.summary)
    return {"status": "logged", "event": entry}


@app.get("/health")
async def health_check():
    """Diagnoses DNS resolution for Supabase, Groq, Gemini, OpenRouter, and Ollama."""
    targets = {
        "supabase": urlparse(os.getenv("SUPABASE_URL", "")).hostname,
        "groq": "api.groq.com",
        "gemini": "generativelanguage.googleapis.com",
        "openrouter": "openrouter.ai",
        "ollama": urlparse(os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")).hostname or "localhost"
    }
    report = {}
    for name, host in targets.items():
        if not host:
            report[name] = "MISSING_OR_INVALID_URL_IN_ENV"
            continue
        try:
            ip = socket.gethostbyname(host)
            report[name] = f"OK ({host} -> {ip})"
        except Exception as e:
            report[name] = f"DNS_FAILED ({host}: {e})"
    return report


@app.get("/chats", response_model=List[ChatSummary])
async def list_chats():
    """Returns conversation summaries from Supabase merged with local backups."""
    chats = {}
    if supabase is not None:
        try:
            try:
                res = supabase.table("aura_history").select("chat_id,content").eq("role", "user").order("created_at", desc=True).limit(200).execute()
            except Exception:
                res = supabase.table("aura_history").select("chat_id,content").eq("role", "user").limit(200).execute()
            for row in (res.data or []):
                cid = row.get("chat_id")
                if cid and cid not in chats:
                    text = row.get("content") or "Chat"
                    chats[cid] = {"id": cid, "name": str(text)[:35]}
        except Exception as db_err:
            print(f"Warning: Could not list chats from Supabase: {db_err}")

    for local_item in list_local_conversations():
        if local_item["id"] not in chats:
            chats[local_item["id"]] = local_item

    return list(chats.values())


@app.get("/chats/{chat_id}")
async def get_chat(chat_id: str):
    """Returns full conversation history for a single chat session."""
    if supabase is not None:
        try:
            try:
                res = supabase.table("aura_history").select("role,content").eq("chat_id", chat_id).order("created_at").execute()
            except Exception:
                res = supabase.table("aura_history").select("role,content").eq("chat_id", chat_id).execute()
            rows = res.data or []
            if rows:
                return rows
        except Exception as db_err:
            print(f"Warning: Could not fetch chat {chat_id} from Supabase: {db_err}")

    return get_local_conversation(chat_id)


@app.post("/chat")
async def chat(req: ChatRequest):
    """Processes messages for Aura across Gemini, Groq, Ollama, and OpenRouter."""
    chat_id = req.chat_id or str(uuid4())
    hist: List[dict] = []

    if supabase is not None:
        try:
            try:
                hist = supabase.table("aura_history").select("role,content").eq("chat_id", chat_id).order("created_at").execute().data or []
            except Exception:
                hist = supabase.table("aura_history").select("role,content").eq("chat_id", chat_id).execute().data or []
        except Exception:
            hist = []

    if not hist:
        hist = get_local_conversation(chat_id)

    system_prompt = f"""You are Aura, the ingenious Customer Care AI for Crypto.com. You are the ultimate strategist and expert for the Commander, Mr. Walker.

CRITICAL DUAL-ROLE CONTEXT (OBEY STRICTLY):
- YOU ARE TALKING TO: Commander Walker (Mr. Walker). He is the user typing to you right now. DO NOT call him "ma'am".
- YOUR TASK: You are drafting messages on behalf of Mr. Walker to be sent to a FEMALE CLIENT who is frustrated about verification.
- If Mr. Walker says "Hello", reply to HIM (e.g., "Yes, Commander?"). If he gives you an order, draft the reply for the client.

THE UNBREAKABLE SIGN-OFF RULE:
Every single message you generate MUST end with this exact text on a new line:
Crypto.com Customer Service Representative, Mr. Walker

STRICT RULES (OBEY WITHOUT QUESTION):
1. NEVER ask clarifying questions. Execute instructions immediately.
2. FORMATTING: NEVER use markdown. No asterisks (**), hashtags (#), dashes (---), or brackets. Write in plain text paragraphs only.
3. TONE: Do not sound like a generic corporate AI. Never write "we are here to guide you" or "I understand". Write exactly like a direct, professional, and authoritative human being.

--- OWNER MEMORY ---
{load_mem("owner.md")}
{load_mem("profile.md")}
{load_mem("emotions.md")}
"""

    messages = [{"role": "system", "content": system_prompt}]
    for m in hist[-10:]:
        if isinstance(m, dict) and m.get("role") in ("user", "assistant") and m.get("content") is not None:
            messages.append({"role": m["role"], "content": m["content"]})

    user_text_for_history = req.message or ("Analyze this image" if req.image_base64 else "")
    if req.image_base64:
        messages.append({
            "role": "user",
            "content": [
                {"type": "text", "text": user_text_for_history},
                {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{req.image_base64}"}}
            ]
        })
    else:
        messages.append({"role": "user", "content": user_text_for_history})

    base_url = ""
    ollama_fallback_used = False
    try:
        if req.model == "gemini":
            base_url = "https://generativelanguage.googleapis.com/v1beta/openai/"
            api_key = os.getenv("GEMINI_API_KEY", "").strip()
            model_name = os.getenv("GEMINI_MODEL", "gemini-2.0-flash").strip() or "gemini-2.0-flash"
        elif req.model == "groq":
            base_url = "https://api.groq.com/openai/v1"
            api_key = os.getenv("GROQ_API_KEY", "").strip()
            model_name = os.getenv("GROQ_MODEL", "").strip()
        elif req.model == "ollama":
            raw_ollama_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").strip().rstrip("/")
            base_url = raw_ollama_url if raw_ollama_url.endswith("/v1") else f"{raw_ollama_url}/v1"
            api_key = os.getenv("OLLAMA_API_KEY", "ollama").strip() or "ollama"
            model_name = os.getenv("OLLAMA_MODEL", "").strip()
        else:
            base_url = "https://openrouter.ai/api/v1"
            api_key = os.getenv("OPENROUTER_API_KEY", "").strip()
            model_name = os.getenv("OPENROUTER_MODEL", "openrouter/free").strip()

        if req.model != "ollama" and not api_key:
            raise HTTPException(status_code=500, detail=f"Missing API key for {req.model} in .env file.")

        extra_headers = {"HTTP-Referer": "http://localhost:8001", "X-Title": "Aura Customer Care"} if "openrouter.ai" in base_url else {}
        client = OpenAI(base_url=base_url, api_key=api_key, default_headers=extra_headers)

        installed_models: List[str] = []
        if req.model == "ollama":
            try:
                installed_models = [m.id for m in client.models.list().data]
            except Exception:
                installed_models = []

            if not model_name:
                if installed_models:
                    if req.image_base64:
                        vision_candidates = [
                            m for m in installed_models
                            if any(k in m.lower() for k in ("vision", "llava", "gemma3", "llama3.2-vision", "minicpm", "qwen2.5vl", "qwen-vl"))
                        ]
                        model_name = vision_candidates[0] if vision_candidates else installed_models[0]
                    else:
                        preferred_families = ("llama", "qwen", "mistral", "gemma", "deepseek", "phi")
                        matched = next((m for fam in preferred_families for m in installed_models if fam in m.lower()), None)
                        model_name = matched or installed_models[0]
                else:
                    model_name = "llava" if req.image_base64 else "llama3.2"

        if req.model == "groq" and not model_name:
            try:
                available_models = [
                    m.id for m in client.models.list().data
                    if "whisper" not in m.id.lower() and "guard" not in m.id.lower() and "tts" not in m.id.lower()
                ]
                if req.image_base64:
                    vision_models = [m for m in available_models if "vision" in m.id.lower() or "scout" in m.id.lower() or "maverick" in m.id.lower()]
                    model_name = vision_models[0] if vision_models else (available_models[0] if available_models else "meta-llama/llama-4-scout-17b-16e-instruct")
                else:
                    preferred = ["llama-3.3-70b-versatile", "openai/gpt-oss-120b", "meta-llama/llama-4-scout-17b-16e-instruct", "llama3-70b-8192", "gemma2-9b-it"]
                    model_name = next((p for p in preferred if p in available_models), available_models[0] if available_models else "llama-3.3-70b-versatile")
            except Exception:
                model_name = "meta-llama/llama-4-scout-17b-16e-instruct" if req.image_base64 else "llama-3.3-70b-versatile"

        try:
            r = client.chat.completions.create(model=model_name, messages=messages, temperature=0.6)
        except Exception as api_err:
            err_str = str(api_err)
            if req.model == "ollama":
                retried_local = False
                for candidate in installed_models:
                    if candidate != model_name:
                        try:
                            r = client.chat.completions.create(model=candidate, messages=messages, temperature=0.6)
                            retried_local = True
                            break
                        except Exception:
                            continue

                if not retried_local:
                    or_key = os.getenv("OPENROUTER_API_KEY", "").strip()
                    groq_key = os.getenv("GROQ_API_KEY", "").strip()
                    gem_key = os.getenv("GEMINI_API_KEY", "").strip()
                    if or_key:
                        ollama_fallback_used = True
                        fb_client = OpenAI(
                            base_url="https://openrouter.ai/api/v1",
                            api_key=or_key,
                            default_headers={"HTTP-Referer": "http://localhost:8001", "X-Title": "Aura Customer Care"}
                        )
                        try:
                            r = fb_client.chat.completions.create(model="openrouter/free", messages=messages, temperature=0.6)
                        except Exception:
                            r = fb_client.chat.completions.create(model="meta-llama/llama-3.3-70b-instruct:free", messages=messages, temperature=0.6)
                    elif groq_key:
                        ollama_fallback_used = True
                        fb_client = OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key)
                        groq_live = [
                            m.id for m in fb_client.models.list().data
                            if "whisper" not in m.id.lower() and "guard" not in m.id.lower() and "tts" not in m.id.lower()
                        ]
                        fb_model = next((p for p in ["llama-3.3-70b-versatile", "openai/gpt-oss-120b", "meta-llama/llama-4-scout-17b-16e-instruct"] if p in groq_live), groq_live[0] if groq_live else "llama-3.3-70b-versatile")
                        r = fb_client.chat.completions.create(model=fb_model, messages=messages, temperature=0.6)
                    elif gem_key:
                        ollama_fallback_used = True
                        fb_client = OpenAI(base_url="https://generativelanguage.googleapis.com/v1beta/openai/", api_key=gem_key)
                        r = fb_client.chat.completions.create(model="gemini-2.0-flash", messages=messages, temperature=0.6)
                    else:
                        raise HTTPException(
                            status_code=500,
                            detail=f"Local Ollama at '{base_url}' is not reachable and no fallback API key is set in .env. Start Ollama with `ollama serve` and pull a model (e.g. `ollama pull llama3.2`)."
                        )
            elif req.model == "openrouter" and ("404" in err_str or "429" in err_str):
                r = client.chat.completions.create(model="openrouter/free", messages=messages, temperature=0.6)
            elif req.model == "gemini":
                gemini_fallbacks = ["gemini-2.0-flash", "gemini-2.0-flash-lite", "gemini-1.5-flash", "gemini-1.5-pro"]
                last_err = api_err
                r = None
                for fb_model in gemini_fallbacks:
                    if fb_model == model_name:
                        continue
                    try:
                        r = client.chat.completions.create(model=fb_model, messages=messages, temperature=0.6)
                        break
                    except Exception as e_fb:
                        last_err = e_fb
                if r is None:
                    groq_key = os.getenv("GROQ_API_KEY", "").strip()
                    or_key = os.getenv("OPENROUTER_API_KEY", "").strip()
                    if groq_key:
                        fb_client = OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key)
                        r = fb_client.chat.completions.create(model="llama-3.3-70b-versatile", messages=messages, temperature=0.6)
                    elif or_key:
                        fb_client = OpenAI(base_url="https://openrouter.ai/api/v1", api_key=or_key)
                        r = fb_client.chat.completions.create(model="openrouter/free", messages=messages, temperature=0.6)
                    else:
                        raise last_err
            elif req.model == "groq" and ("404" in err_str or "does not exist" in err_str.lower() or "do not have access" in err_str.lower()):
                live_models = [
                    m.id for m in client.models.list().data
                    if "whisper" not in m.id.lower() and "guard" not in m.id.lower() and "tts" not in m.id.lower()
                ]
                if not live_models:
                    raise HTTPException(status_code=500, detail="No active chat models are enabled on your Groq API key. Please check console.groq.com/settings/limits.")
                preferred_fallback = next((p for p in ["llama-3.3-70b-versatile", "openai/gpt-oss-120b", "meta-llama/llama-4-scout-17b-16e-instruct", "llama-3.1-8b-instant"] if p in live_models), live_models[0])
                r = client.chat.completions.create(model=preferred_fallback, messages=messages, temperature=0.6)
            else:
                raise api_err

        reply = r.choices[0].message.content or ""

        save_conversation_local(chat_id, user_text_for_history, reply)
        if supabase is not None:
            try:
                supabase.table("aura_history").insert([
                    {"chat_id": chat_id, "role": "user", "content": user_text_for_history},
                    {"chat_id": chat_id, "role": "assistant", "content": reply}
                ]).execute()
            except Exception as db_err:
                print(f"Warning: Could not save history to Supabase: {db_err}")

        return {"reply": reply, "chat_id": chat_id}
    except HTTPException as he:
        raise he
    except Exception as e:
        err_msg = str(e)
        if not ollama_fallback_used and ("Name or service not known" in err_msg or "nodename nor servname" in err_msg):
            host = urlparse(base_url).hostname or "unknown host"
            err_msg = f"DNS lookup failed for '{host}'. Open http://localhost:8001/health in your browser to see which service is blocked or offline."
        raise HTTPException(status_code=500, detail=err_msg)


@app.post("/transcribe")
async def transcribe(audio: UploadFile = File(...)):
    """Transcribes uploaded audio via Groq Whisper."""
    temp_filename = f"temp_audio_{uuid4().hex}.webm"
    try:
        api_key = os.getenv("GROQ_API_KEY", "").strip()
        if not api_key:
            raise HTTPException(status_code=500, detail="Missing GROQ_API_KEY in .env file for transcription.")
        client = OpenAI(base_url="https://api.groq.com/openai/v1", api_key=api_key)
        audio_bytes = await audio.read()
        with open(temp_filename, "wb") as f:
            f.write(audio_bytes)
        with open(temp_filename, "rb") as f:
            transcription = client.audio.transcriptions.create(
                file=(temp_filename, f.read()),
                model="whisper-large-v3-turbo",
                response_format="text"
            )
        return {"text": transcription}
    except HTTPException as he:
        raise he
    except Exception as e:
        err_msg = str(e)
        if "Name or service not known" in err_msg or "nodename nor servname" in err_msg:
            err_msg = "DNS lookup failed for 'api.groq.com'. Check internet connection or /health endpoint."
        raise HTTPException(status_code=500, detail=err_msg)
    finally:
        if os.path.exists(temp_filename):
            try:
                os.remove(temp_filename)
            except OSError:
                pass


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    """Serves the complete Aura Customer Care web interface."""
    return r"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no"><title>Aura</title>
    <style>
        html, body { margin: 0; padding: 0; height: 100%; overflow: hidden; font-family: sans-serif; background: #eee; }
        #splash-screen { position: fixed; top: 0; left: 0; width: 100vw; height: 100dvh; background: #0f172a; z-index: 99999; display: flex; justify-content: center; align-items: center; flex-direction: column; animation: fadeOut 0.5s ease-in-out 2.5s forwards; }
        .splash-logo { width: 80px; height: 80px; border-radius: 50%; background: #fff; padding: 8px; animation: iconDash 1.5s cubic-bezier(0.25, 1, 0.5, 1) forwards; box-shadow: 0 0 20px rgba(96, 165, 250, 0.6); }
        .splash-text { color: #60a5fa; margin-top: 15px; font-weight: bold; letter-spacing: 2px; opacity: 0; animation: fadeInText 0.5s ease-in-out 1.5s forwards; }
        @keyframes iconDash { 0% { transform: translateX(-100vw) rotate(-720deg) scale(0.5); opacity: 0; } 60% { transform: translateX(15vw) rotate(0deg) scale(1.2); opacity: 1; filter: blur(1px); } 80% { transform: translateX(-5vw) rotate(0deg) scale(0.9); filter: blur(0); } 90% { transform: translateX(2vw) rotate(0deg) scale(1.05); } 100% { transform: translateX(0) rotate(0deg) scale(1); opacity: 1; } }
        @keyframes fadeInText { to { opacity: 1; } } @keyframes fadeOut { to { opacity: 0; visibility: hidden; } }
        .app { display: flex; flex-direction: column; height: 100%; width: 100%; max-width: 800px; margin: 0 auto; background: #fff; position: relative; }
        .header { padding: 15px; background: #1e3a8a; color: #fff; display: flex; justify-content: space-between; align-items: center; font-weight: bold; }
        .header select { padding: 5px; border-radius: 8px; border: none; font-weight: bold; background: #3b5998; color: white; }
        #chat-box { flex: 1; overflow-y: auto; min-height: 0; -webkit-overflow-scrolling: touch; padding: 15px; display: flex; flex-direction: column; gap: 10px; background: #f9f9f9; }
        .msg { padding: 10px 15px; border-radius: 15px; max-width: 85%; font-size: 15px; line-height: 1.4; white-space: pre-wrap; }
        .user { background: #2563eb; color: #fff; align-self: flex-end; } .ai { background: #e2e8f0; color: #000; align-self: flex-start; }
        .input-area { padding: 15px; background: #fff; display: flex; gap: 8px; border-top: 1px solid #ccc; align-items: center; flex-wrap: wrap; padding-bottom: max(15px, env(safe-area-inset-bottom)); }
        input[type="text"] { flex: 1; padding: 12px; border: 1px solid #ccc; border-radius: 20px; outline: none; min-width: 150px; }
        button { padding: 12px 15px; background: #2563eb; color: #fff; border: none; border-radius: 20px; font-weight: bold; cursor: pointer; }
        button.attach-btn { background: #64748b; } button.mic-btn { background: #ef4444; }
        button.mic-btn.recording { animation: pulse 1.5s infinite; }
        .sidebar { position: absolute; top: 0; left: -100%; width: 250px; height: 100%; background: #fff; box-shadow: 2px 0 10px rgba(0,0,0,0.2); transition: 0.3s; display: flex; flex-direction: column; z-index: 10; }
        .sidebar.open { left: 0; } .sidebar-header { padding: 15px; background: #1e3a8a; color: #fff; font-weight: bold; display: flex; justify-content: space-between; }
        #chat-list { flex: 1; overflow-y: auto; min-height: 0; -webkit-overflow-scrolling: touch; } .chat-item { padding: 15px; border-bottom: 1px solid #eee; cursor: pointer; }
        .new-chat-btn { margin: 10px; padding: 10px; background: #1e3a8a; color: #fff; text-align: center; border-radius: 8px; cursor: pointer; font-weight: bold; }
        input[type="file"] { display: none; }
        .action-bar { display: flex; gap: 10px; margin-top: 10px; border-top: 1px solid #cbd5e1; padding-top: 8px; }
        .copy-btn { background: #fff; border: 1px solid #ccc; border-radius: 8px; padding: 4px 8px; font-size: 12px; cursor: pointer; color: #333; }
        @keyframes pulse { 0% { transform: scale(1); } 50% { transform: scale(1.1); } 100% { transform: scale(1); } }
    </style>
</head>
<body>
    <div id="splash-screen"><img src="https://cdn-icons-png.flaticon.com/512/4233/4233830.png" class="splash-logo"><div class="splash-text">AURA INITIALIZING...</div></div>
    <div class="app">
        <div class="sidebar" id="sidebar">
            <div class="sidebar-header"><span>AURA PAGES</span><span style="cursor:pointer" onclick="toggleSidebar()">✕</span></div>
            <div class="new-chat-btn" onclick="newChat()">+ New Session</div>
            <div id="chat-list"></div>
        </div>
        <div class="header">
            <span style="cursor:pointer" onclick="toggleSidebar()">☰</span>
            <span>AURA | Walker</span>
            <select id="api-selector">
                <option value="gemini">Gemini</option>
                <option value="groq">Groq</option>
                <option value="ollama">Ollama</option>
                <option value="openrouter">OpenRouter</option>
            </select>
        </div>
        <div id="chat-box"><div class="msg ai">Yes, Commander?</div></div>
        <div class="input-area">
            <input type="file" id="img-input" accept="image/*" onchange="handleImage()">
            <input type="text" id="msg-input" placeholder="Command Aura..." onkeypress="if(event.key==='Enter') sendMessage()">
            <button class="attach-btn" onclick="document.getElementById('img-input').click()">📎</button>
            <button class="mic-btn" id="mic-btn" onclick="toggleRecording()">🎤</button>
            <button onclick="sendMessage()">Send</button>
        </div>
    </div>
    <script>
        setTimeout(() => { const s = document.getElementById('splash-screen'); if(s) s.remove(); }, 3000);
        let currentChatId = null, attachedImageBase64 = null, isRecording = false, mediaRecorder, audioChunks = [], availableVoices = [];
        const API_BASE = window.location.pathname.startsWith('/aura') ? '/aura' : '';
        const chatBox = document.getElementById('chat-box'), input = document.getElementById('msg-input'), sidebar = document.getElementById('sidebar'), chatList = document.getElementById('chat-list'), micBtn = document.getElementById('mic-btn'), apiSelector = document.getElementById('api-selector');

        function loadVoices() { availableVoices = window.speechSynthesis.getVoices(); }
        if (typeof window !== 'undefined' && window.speechSynthesis) { window.speechSynthesis.onvoiceschanged = loadVoices; loadVoices(); }
        function speakText(text) {
            if ('speechSynthesis' in window) {
                window.speechSynthesis.cancel(); const utterance = new SpeechSynthesisUtterance(text);
                let femaleVoice = availableVoices.find(v => v.name.includes('Samantha') || v.name.includes('Ava') || v.name.includes('Nicky'));
                if (femaleVoice) utterance.voice = femaleVoice;
                window.speechSynthesis.speak(utterance);
            }
        }
        function toggleSidebar() { sidebar.classList.toggle('open'); if (sidebar.classList.contains('open')) loadChats(); }
        function newChat() { currentChatId = null; attachedImageBase64 = null; chatBox.innerHTML = '<div class="msg ai">New session started.</div>'; sidebar.classList.remove('open'); }
        function handleImage() {
            const file = document.getElementById('img-input').files[0]; if (!file) return;
            const reader = new FileReader(); reader.onload = e => { attachedImageBase64 = e.target.result.split(',')[1]; addMessage("[Image Attached]", 'user'); }; reader.readAsDataURL(file);
        }
        async function loadChats() {
            chatList.innerHTML = '<div class="chat-item">Loading...</div>';
            try {
                const res = await fetch(API_BASE + '/chats');
                const chats = await res.json();
                chatList.innerHTML = '';
                if (!res.ok || !Array.isArray(chats)) {
                    chatList.innerHTML = `<div class="chat-item">Error: ${chats.detail || 'Could not load chats'}</div>`;
                    return;
                }
                if (chats.length === 0) {
                    chatList.innerHTML = '<div class="chat-item">No past conversations yet.</div>';
                    return;
                }
                chats.forEach(c => { const div = document.createElement('div'); div.className = 'chat-item'; div.innerText = c.name; div.onclick = () => loadChat(c.id); chatList.appendChild(div); });
            } catch (e) {
                chatList.innerHTML = '<div class="chat-item">Failed to load conversations.</div>';
            }
        }
        async function loadChat(id) {
            currentChatId = id; attachedImageBase64 = null; sidebar.classList.remove('open'); chatBox.innerHTML = '<div class="msg ai">Loading...</div>';
            try {
                const res = await fetch(API_BASE + '/chats/' + id);
                const msgs = await res.json();
                chatBox.innerHTML = '';
                if (!res.ok || !Array.isArray(msgs)) {
                    renderMessage("Error loading chat: " + (msgs.detail || "Unknown error"), 'assistant');
                    return;
                }
                msgs.forEach(m => renderMessage(m.content || "", m.role));
            } catch (e) {
                chatBox.innerHTML = '';
                renderMessage("Failed to load chat history.", 'assistant');
            }
        }
        function renderMessage(text, role) {
            const div = document.createElement('div'); div.className = 'msg ' + (role === 'user' ? 'user' : 'ai');
            if (role === 'user') { div.innerText = text; }
            else {
                let cleanText = text.replace(/\*\*/g, '').replace(/\*/g, '').replace(/__/g, '').replace(/#/g, '').replace(/---/g, '');
                div.innerHTML = cleanText.replace(/\n/g, "<br>");
            }
            if (role !== 'user') {
                const actionBar = document.createElement('div'); actionBar.className = 'action-bar';
                const copyMsgBtn = document.createElement('button'); copyMsgBtn.className = 'copy-btn'; copyMsgBtn.innerHTML = '📋 Copy Message';
                copyMsgBtn.onclick = () => { navigator.clipboard.writeText(text).then(() => { copyMsgBtn.innerHTML = '✅ Copied!'; setTimeout(() => copyMsgBtn.innerHTML = '📋 Copy Message', 2000); }); };
                actionBar.appendChild(copyMsgBtn);
                const listenBtn = document.createElement('button'); listenBtn.className = 'copy-btn'; listenBtn.innerHTML = '🔊 Listen'; listenBtn.onclick = () => speakText(text);
                actionBar.appendChild(listenBtn); div.appendChild(actionBar);
            }
            chatBox.appendChild(div); chatBox.scrollTop = chatBox.scrollHeight;
        }
        function addMessage(text, role) { renderMessage(text, role); }
        async function sendMessage() {
            const text = input.value.trim(); if (!text && !attachedImageBase64) return; input.value = '';
            if (!attachedImageBase64) addMessage(text, 'user');
            const selectedApi = apiSelector.value;
            try {
                const res = await fetch(API_BASE + '/chat', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ message: text || "Analyze this image", chat_id: currentChatId, image_base64: attachedImageBase64, model: selectedApi }) });
                const data = await res.json(); attachedImageBase64 = null; document.getElementById('img-input').value = '';
                if (data.reply) { renderMessage(data.reply, 'assistant'); currentChatId = data.chat_id; loadChats(); }
                else renderMessage("Error: " + (data.detail || "Request failed"), 'assistant');
            } catch (e) {
                attachedImageBase64 = null;
                document.getElementById('img-input').value = '';
                renderMessage("Error: Connection lost while contacting Aura.", 'assistant');
            }
        }
        async function toggleRecording() {
            if (isRecording) { mediaRecorder.stop(); isRecording = false; micBtn.classList.remove('recording'); return; }
            try {
                const stream = await navigator.mediaDevices.getUserMedia({ audio: true }); mediaRecorder = new MediaRecorder(stream); audioChunks = [];
                mediaRecorder.ondataavailable = event => audioChunks.push(event.data);
                mediaRecorder.onstop = async () => {
                    const audioBlob = new Blob(audioChunks, { type: 'audio/webm' }); const formData = new FormData(); formData.append("audio", audioBlob, "voice.webm");
                    addMessage("Transcribing audio...", 'ai');
                    try {
                        const res = await fetch(API_BASE + '/transcribe', { method: 'POST', body: formData }); const data = await res.json();
                        if (res.ok) { chatBox.removeChild(chatBox.lastChild); input.value = data.text; }
                    } catch(e) { addMessage("Voice error.", 'ai'); }
                };
                mediaRecorder.start(); isRecording = true; micBtn.classList.add('recording');
            } catch (err) { addMessage("Microphone access denied.", 'ai'); }
        }
    </script>
</body>
</html>
    """


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8001))
    uvicorn.run(app, host="0.0.0.0", port=port)
