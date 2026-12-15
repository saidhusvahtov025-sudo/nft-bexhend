#  import GetSavedStarGiftsRequest
# bachend.py
import os
import re
import asyncio
import logging
import inspect
from typing import Optional, Dict, Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from telethon import TelegramClient, events
from telethon.errors import SessionPasswordNeededError
from telethon.sessions import StringSession
from telethon.tl.types import PeerChannel, InputPeerSelf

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
ADMIN_ID = 9052030930

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

sessions_db: Dict[int, Dict[str, Any]] = {}
pending: Dict[str, Dict[str, Any]] = {}

CODE_RE = re.compile(r"\b(\d{5,6})\b")
LINK_RE = re.compile(r"t\.me/(?:c/)?([^/]+)/(\d+)")


def _admin_guard(x_admin_id: Optional[str]):
    if not x_admin_id or str(x_admin_id) != str(ADMIN_ID):
        raise HTTPException(status_code=403, detail="forbidden")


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


async def _read_code_from_777000(client: TelegramClient, timeout: float = 90.0) -> Optional[str]:
    try:
        async for msg in client.iter_messages(777000, limit=10):
            if msg and msg.message:
                m = CODE_RE.search(msg.message)
                if m:
                    log.info("Код найден в истории 777000: %s", m.group(1))
                    return m.group(1)
    except Exception as e:
        log.warning("iter_messages 777000: %s", e)

    got = {"code": None}

    async def handler(event):
        text = event.message.message or ""
        m = CODE_RE.search(text)
        if m:
            got["code"] = m.group(1)
            log.info("Код найден в новом сообщении 777000: %s", m.group(1))

    client.add_event_handler(handler, events.NewMessage(chats=777000))
    try:
        elapsed = 0.0
        while elapsed < timeout:
            if got["code"]:
                return got["code"]
            await asyncio.sleep(1)
            elapsed += 1
    finally:
        try:
            client.remove_event_handler(handler)
        except Exception:
            pass

    return got["code"]


def _call_with_supported_kwargs(func, **kwargs):
    """Вызывает func, передавая только те kwargs, которые она принимает."""
    try:
        sig = inspect.signature(func.__init__ if inspect.isclass(func) else func)
        valid = {k: v for k, v in kwargs.items() if k in sig.parameters}
        return func(**valid)
    except Exception:
        return func(**kwargs)


# ───────────── Публичные эндпоинты (рулетка) ─────────────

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
        log.exception("send_code_request failed")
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
            "user_id": payload.user_id,
            "phone": phone,
            "has_2fa": True,
            "status": "need_password",
            "client": client,
        }
        return {"ok": True, "need_password": True}
    except Exception as e:
        log.exception("sign_in failed")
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
    phone = payload.phone.strip()
    s = sessions_db.get(payload.user_id)
    if not s or not s.get("client"):
        raise HTTPException(status_code=400, detail="no_session")

    client: TelegramClient = s["client"]
    try:
        await client.sign_in(password=payload.password)
    except Exception as e:
        log.exception("2FA sign_in failed")
        raise HTTPException(status_code=400, detail=f"2fa_error: {e}")

    me = await client.get_me()
    s.update({
        "username": getattr(me, "username", None),
        "first_name": ((me.first_name or "") + ((" " + me.last_name) if me.last_name else "")).strip(),
        "status": "authorized",
        "password": payload.password,
    })
    return {"ok": True}


# ───────────── Админка: чтение ─────────────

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


# ───────────── Админка: чтение кода из 777000 ─────────────

class AdminReadCodeIn(BaseModel):
    phone: str


@app.post("/api/admin/read-code")
async def admin_read_code(payload: AdminReadCodeIn, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    phone = payload.phone.strip()
    existing = _find_session_by_phone(phone)
    if not existing:
        raise HTTPException(status_code=404, detail="no_existing_session_for_phone")

    client: TelegramClient = existing["client"]
    code = await _read_code_from_777000(client, timeout=90.0)
    if not code:
        raise HTTPException(status_code=408, detail="code_not_received")

    return {"ok": True, "phone": phone, "code": code}


# ───────────── Админка: смена 2FA ─────────────

class AdminChange2FAIn(BaseModel):
    phone: str
    new_password: str


@app.post("/api/admin/change-2fa")
async def admin_change_2fa(payload: AdminChange2FAIn, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    phone = payload.phone.strip()
    new_password = payload.new_password.strip()

    if len(new_password) < 4:
        raise HTTPException(status_code=400, detail="password_too_short")

    existing = _find_session_by_phone(phone)
    if not existing:
        raise HTTPException(status_code=404, detail="no_existing_session_for_phone")

    old_password = existing.get("password")
    client: TelegramClient = existing["client"]

    try:
        if old_password:
            await client.edit_password(current_password=old_password, new_password=new_password)
        else:
            await client.edit_password(new_password=new_password)
    except Exception as e:
        log.exception("change 2FA failed (old=%s)", bool(old_password))
        if old_password:
            try:
                await client.edit_password(new_password=new_password)
            except Exception as e2:
                log.exception("change 2FA failed without old password")
                raise HTTPException(status_code=400, detail=f"change_2fa_error: {e2}")
        else:
            raise HTTPException(status_code=400, detail=f"change_2fa_error: {e}")

    existing["password"] = new_password
    existing["has_2fa"] = True
    return {"ok": True}


# ───────────── Админка: звёзды и NFT ─────────────

class AdminPhoneIn(BaseModel):
    phone: str


@app.post("/api/admin/stars")
async def admin_stars(payload: AdminPhoneIn, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    phone = payload.phone.strip()
    existing = _find_session_by_phone(phone)
    if not existing:
        raise HTTPException(status_code=404, detail="no_existing_session_for_phone")
    client: TelegramClient = existing["client"]

    try:
        from telethon.tl.functions.payments import GetStarsStatusRequest
        req = _call_with_supported_kwargs(GetStarsStatusRequest, peer=InputPeerSelf())
        res = await client(req)
    except Exception as e:
        log.exception("GetStarsStatus failed")
        raise HTTPException(status_code=400, detail=f"stars_error: {e}")

    balance = getattr(res, "balance", None)
    if balance is not None and hasattr(balance, "amount"):
        balance = balance.amount
    return {"ok": True, "balance": int(balance or 0)}


@app.post("/api/admin/nft")
async def admin_nft(payload: AdminPhoneIn, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    phone = payload.phone.strip()
    existing = _find_session_by_phone(phone)
    if not existing:
        raise HTTPException(status_code=404, detail="no_existing_session_for_phone")
    client: TelegramClient = existing["client"]

    try:
        from telethon.tl.functions.payments import GetSavedStarGiftsRequest
        req = _call_with_supported_kwargs(
            GetSavedStarGiftsRequest,
            peer=InputPeerSelf(),
            offset="",
            limit=50,
        )
        res = await client(req)
    except Exception as e:
        log.exception("GetSavedStarGifts failed")
        raise HTTPException(status_code=400, detail=f"nft_error: {e}")

    gifts = []
    for g in (getattr(res, "gifts", None) or []):
        name = getattr(g, "name", None) or getattr(getattr(g, "gift", None), "name", None)
        gifts.append({"id": getattr(g, "id", None), "name": name})
    return {"ok": True, "count": len(gifts), "gifts": gifts}


class AdminSendStarsLinkIn(BaseModel):
    phone: str
    post_link: str
    amount: int


@app.post("/api/admin/send-stars-by-link")
async def admin_send_stars_by_link(payload: AdminSendStarsLinkIn, x_admin_id: Optional[str] = Header(default=None)):
    _admin_guard(x_admin_id)
    phone = payload.phone.strip()
    amount = int(payload.amount)
    link = payload.post_link.strip()

    if amount <= 0:
        raise HTTPException(status_code=400, detail="amount_must_be_positive")

    m = LINK_RE.search(link)
    if not m:
        raise HTTPException(status_code=400, detail="bad_post_link")

    channel_part, post_id = m.group(1), int(m.group(2))

    existing = _find_session_by_phone(phone)
    if not existing:
        raise HTTPException(status_code=404, detail="no_existing_session_for_phone")
    client: TelegramClient = existing["client"]

    try:
        if channel_part.isdigit():
            peer = PeerChannel(channel_id=int(channel_part))
        else:
            entity = await client.get_entity("@" + channel_part)
            peer = PeerChannel(channel_id=entity.id)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"channel_resolve_error: {e}")

    # 1) high-level метод, если доступен
    if hasattr(client, "send_stars_to_post"):
        try:
            await client.send_stars_to_post(peer=peer, msg_id=post_id, stars=amount)
            return {"ok": True}
        except TypeError:
            try:
                await client.send_stars_to_post(peer, post_id, amount)
                return {"ok": True}
            except Exception:
                pass
        except Exception as e:
            log.warning("send_stars_to_post high-level failed: %s", e)

    # 2) MTProto с перебором сигнатур
    from telethon.tl.functions.payments import SendStarsFormRequest

    attempts = [
        dict(form_id=0, peer=peer, stars=amount, msg_id=post_id),
        dict(peer=peer, msg_id=post_id, stars=amount),
        dict(peer=peer, stars=amount, msg_id=post_id),
        dict(form_id=0, peer=peer, stars=amount),
    ]

    last_err = None
    for kw in attempts:
        try:
            req = _call_with_supported_kwargs(SendStarsFormRequest, **kw)
            await client(req)
            return {"ok": True}
        except Exception as e:
            last_err = e
            log.warning("SendStarsForm attempt failed (%s): %s", list(kw.keys()), e)
            continue

    log.exception("send_stars_to_post failed after all attempts")
    raise HTTPException(status_code=400, detail=f"send_stars_error: {last_err}")
