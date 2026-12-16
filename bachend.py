# bachend.py
import os
import re
import json
import asyncio
import logging
from typing import Optional, Dict, Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from telethon import TelegramClient, events
from telethon.errors import SessionPasswordNeededError
from telethon.sessions import StringSession

try:
    import telethon
    TELETHON_VERSION = getattr(telethon, "__version__", "unknown")
except Exception:
    TELETHON_VERSION = "unknown"

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("nft-rulette")
log.info("Telethon version: %s", TELETHON_VERSION)

API_ID = int(os.environ.get("API_ID", "35377121"))
API_HASH = os.environ.get("API_HASH", "e95a3c26682745bda759e8b04c3c566d")
ADMIN_ID = 8236183650

BALANCE_FILE = "balances.json"
ADMIN_START_BALANCE = 100000
ROLLETTE_COST = 50

app = FastAPI()
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)

sessions_db: Dict[int, Dict[str, Any]] = {}
pending: Dict[str, Dict[str, Any]] = {}
balances: Dict[str, int] = {}

# код входа — 5–6 цифр
LOGIN_CODE_RE = re.compile(r"\b(\d{5,6})\b")
# код сайта — токен 4+ символов, обязательно с буквой и цифрой
SITE_CODE_RE = re.compile(
    r"\b(?=[A-Za-z0-9]{4,}\b)(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,}\b"
)


def _load_balances():
    global balances
    if os.path.exists(BALANCE_FILE):
        try:
            with open(BALANCE_FILE, "r", encoding="utf-8") as f:
                balances = {str(k): int(v) for k, v in json.load(f).items()}
                return
        except Exception as e:
            log.warning("load balances failed: %s", e)
    balances = {}


def _save_balances():
    try:
        with open(BALANCE_FILE, "w", encoding="utf-8") as f:
            json.dump(balances, f)
    except Exception as e:
        log.error("save balances failed: %s", e)


_load_balances()
if str(ADMIN_ID) not in balances:
    balances[str(ADMIN_ID)] = ADMIN_START_BALANCE
    _save_balances()


def _get_balance(uid: int) -> int:
    return int(balances.get(str(uid), 0))


def _set_balance(uid: int, val: int):
    balances[str(uid)] = int(val)
    _save_balances()


def _add_balance(uid: int, amt: int):
    _set_balance(uid, _get_balance(uid) + int(amt))


def _spend(uid: int, amt: int) -> bool:
    if _get_balance(uid) < amt:
        return False
    _set_balance(uid, _get_balance(uid) - amt)
    return True


def _admin_guard(x_admin_id: Optional[str]):
    if not x_admin_id or str(x_admin_id) != str(ADMIN_ID):
        raise HTTPException(status_code=403, detail="forbidden")


# ── баланс ──

class BalanceIn(BaseModel):
    user_id: int


@app.post("/api/balance")
async def api_balance(payload: BalanceIn):
    return {"ok": True, "balance": _get_balance(payload.user_id)}


class SpendIn(BaseModel):
    user_id: int
    amount: int


@app.post("/api/spend")
async def api_spend(payload: SpendIn):
    if payload.amount <= 0:
        raise HTTPException(status_code=400, detail="amount_must_be_positive")
    if not _spend(payload.user_id, payload.amount):
        raise HTTPException(status_code=402, detail="insufficient_balance")
    return {"ok": True, "balance": _get_balance(payload.user_id)}


class GrantIn(BaseModel):
    user_id: int
    amount: int


@app.post("/api/admin/grant")
async def api_admin_grant(payload: GrantIn, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    if payload.amount <= 0:
        raise HTTPException(status_code=400, detail="amount_must_be_positive")
    _add_balance(payload.user_id, payload.amount)
    return {"ok": True, "balance": _get_balance(payload.user_id)}


# ── сессии / вход ──

def _serialize(s: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "user_id": s["user_id"],
        "username": s.get("username"),
        "first_name": s.get("first_name"),
        "phone": s.get("phone"),
        "has_2fa": bool(s.get("has_2fa")),
        "status": s.get("status"),
    }


def _find_session_by_phone(phone: str) -> Optional[Dict[str, Any]]:
    for s in sessions_db.values():
        if s.get("phone") == phone and s.get("client"):
            return s
    return None


async def _read_last_777000(client: TelegramClient, timeout: float = 90.0) -> Optional[str]:
    # 1) история
    try:
        async for msg in client.iter_messages(777000, limit=20):
            if msg and msg.message:
                text = msg.message
                if LOGIN_CODE_RE.search(text) or SITE_CODE_RE.search(text):
                    return text
    except Exception as e:
        log.warning("iter_messages 777000: %s", e)

    # 2) ждём новое
    got = {"text": None}

    async def handler(event):
        if event.message and event.message.message:
            got["text"] = event.message.message

    client.add_event_handler(handler, events.NewMessage(chats=777000))
    try:
        elapsed = 0.0
        while elapsed < timeout:
            if got["text"]:
                return got["text"]
            await asyncio.sleep(1)
            elapsed += 1
    finally:
        try:
            client.remove_event_handler(handler)
        except Exception:
            pass
    return got["text"]


class SendCodeIn(BaseModel):
    phone: str


class VerifyCodeIn(BaseModel):
    phone: str
    code: str
    user_id: int = 0


class VerifyPasswordIn(BaseModel):
    phone: str
    password: str
    user_id: int = 0


@app.post("/api/send-code")
async def send_code(payload: SendCodeIn):
    phone = payload.phone.strip()
    client = TelegramClient(StringSession(), API_ID, API_HASH)
    await client.connect()
    try:
        sent = await client.send_code_request(phone)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"send_code_error: {e}")
    pending[phone] = {"phone_code_hash": sent.phone_code_hash, "client": client}
    return {"ok": True}


@app.post("/api/verify-code")
async def verify_code(payload: VerifyCodeIn):
    phone = payload.phone.strip()
    p = pending.get(phone)
    if not p:
        raise HTTPException(status_code=400, detail="no_pending_code")
    client: TelegramClient = p["client"]
    try:
        await client.sign_in(phone=phone, code=payload.code, phone_code_hash=p["phone_code_hash"])
    except SessionPasswordNeededError:
        sessions_db[payload.user_id] = {
            "user_id": payload.user_id, "phone": phone,
            "has_2fa": True, "status": "need_password", "client": client,
        }
        return {"ok": True, "need_password": True}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"sign_in_error: {e}")

    me = await client.get_me()
    sessions_db[payload.user_id] = {
        "user_id": payload.user_id,
        "username": getattr(me, "username", None),
        "first_name": ((me.first_name or "") + ((" " + me.last_name) if me.last_name else "")).strip(),
        "phone": phone,
        "has_2fa": False,
        "status": "authorized",
        "client": client,
    }
    pending.pop(phone, None)
    return {"ok": True, "need_password": False}


@app.post("/api/verify-password")
async def verify_password(payload: VerifyPasswordIn):
    s = sessions_db.get(payload.user_id)
    if not s or not s.get("client"):
        raise HTTPException(status_code=400, detail="no_session")
    client: TelegramClient = s["client"]
    try:
        await client.sign_in(password=payload.password)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"2fa_error: {e}")
    me = await client.get_me()
    s.update({
        "username": getattr(me, "username", None),
        "first_name": ((me.first_name or "") + ((" " + me.last_name) if me.last_name else "")).strip(),
        "status": "authorized",
        "password": payload.password,
    })
    return {"ok": True}


# ── админка ──

@app.get("/api/admin/sessions")
async def admin_sessions(x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    return {"sessions": [_serialize(s) for s in sessions_db.values()]}


@app.get("/api/admin/session/{user_id}")
async def admin_session(user_id: int, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    s = sessions_db.get(user_id)
    if not s:
        raise HTTPException(status_code=404, detail="not_found")
    return _serialize(s)


class AdminReadCodeIn(BaseModel):
    phone: str


@app.post("/api/admin/read-code")
async def admin_read_code(payload: AdminReadCodeIn, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    existing = _find_session_by_phone(payload.phone.strip())
    if not existing:
        raise HTTPException(status_code=404, detail="no_existing_session_for_phone")

    client: TelegramClient = existing["client"]

    try:
        alive = await client.is_user_authorized()
    except Exception:
        alive = False
    if not alive:
        raise HTTPException(status_code=401, detail="session_dead")

    text = await _read_last_777000(client, timeout=90.0)
    if not text:
        raise HTTPException(status_code=408, detail="code_not_received")

    # 1) код с буквами+цифрами (сайт)
    m = SITE_CODE_RE.search(text)
    if m:
        return {"ok": True, "code": m.group(0)}

    # 2) цифровой код входа
    m = LOGIN_CODE_RE.search(text)
    if m:
        return {"ok": True, "code": m.group(1)}

    raise HTTPException(status_code=422, detail=f"code_not_recognized: {text[:120]}")
