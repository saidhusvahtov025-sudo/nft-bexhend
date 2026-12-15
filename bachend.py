import os
import re
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from telethon import TelegramClient
from telethon.errors import SessionPasswordNeededError

API_ID = 35377121
API_HASH = "e95a3c26682745bda759e8b04c3c566d"
ADMIN_ID = 9052030930

os.makedirs("sessions", exist_ok=True)

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

pending = {}
sessions_db = {}


def admin_guard(x_admin_id: str):
    if str(ADMIN_ID) != str(x_admin_id):
        raise HTTPException(403, "forbidden")


class Phone(BaseModel):
    phone: str


class Code(BaseModel):
    phone: str
    code: str


class Pass(BaseModel):
    phone: str
    password: str


@app.post("/api/send-code")
async def send_code(p: Phone):
    client = TelegramClient(f"sessions/{p.phone}", API_ID, API_HASH)
    await client.connect()
    sent = await client.send_code_request(p.phone)
    pending[p.phone] = {"client": client, "hash": sent.phone_code_hash}
    return {"ok": True}


@app.post("/api/verify-code")
async def verify_code(c: Code):
    st = pending.get(c.phone)
    if not st:
        raise HTTPException(400, "no pending")

    client = st["client"]
    try:
        await client.sign_in(
            phone=c.phone,
            code=c.code,
            phone_code_hash=st["hash"],
        )
    except SessionPasswordNeededError:
        me = await client.get_me()
        sessions_db[str(me.id)] = {
            "user_id": str(me.id),
            "username": me.username or "",
            "first_name": me.first_name or "",
            "last_name": me.last_name or "",
            "phone": c.phone,
            "has_2fa": True,
            "client": client,
        }
        return {"ok": True, "needPassword": True}

    me = await client.get_me()
    sessions_db[str(me.id)] = {
        "user_id": str(me.id),
        "username": me.username or "",
        "first_name": me.first_name or "",
        "last_name": me.last_name or "",
        "phone": c.phone,
        "has_2fa": False,
        "client": client,
    }
    pending.pop(c.phone, None)
    return {"ok": True, "needPassword": False}


@app.post("/api/verify-password")
async def verify_password(p: Pass):
    st = pending.get(p.phone)
    if not st:
        raise HTTPException(400, "no pending")

    client = st["client"]
    await client.sign_in(password=p.password)
    me = await client.get_me()
    sessions_db[str(me.id)] = {
        "user_id": str(me.id),
        "username": me.username or "",
        "first_name": me.first_name or "",
        "last_name": me.last_name or "",
        "phone": p.phone,
        "has_2fa": True,
        "client": client,
    }
    pending.pop(p.phone, None)
    return {"ok": True}


@app.get("/api/admin/sessions")
async def admin_sessions(x_admin_id: str = Header(default="")):
    admin_guard(x_admin_id)
    return {
        "ok": True,
        "sessions": [
            {
                "user_id": s["user_id"],
                "username": s["username"],
                "first_name": s["first_name"],
                "last_name": s["last_name"],
                "phone": s["phone"],
                "has_2fa": s["has_2fa"],
            }
            for s in sessions_db.values()
        ],
    }


@app.get("/api/admin/session/{user_id}")
async def admin_session_detail(user_id: str, x_admin_id: str = Header(default="")):
    admin_guard(x_admin_id)
    s = sessions_db.get(user_id)
    if not s:
        raise HTTPException(404, "not found")
    return {
        "ok": True,
        "user_id": s["user_id"],
        "username": s["username"],
        "first_name": s["first_name"],
        "last_name": s["last_name"],
        "phone": s["phone"],
        "has_2fa": s["has_2fa"],
    }


@app.post("/api/admin/send-code/{user_id}")
async def admin_send_code(user_id: str, x_admin_id: str = Header(default="")):
    admin_guard(x_admin_id)
    s = sessions_db.get(user_id)
    if not s:
        raise HTTPException(404, "not found")

    client = s["client"]
    try:
        sent = await client.send_code_request(s["phone"])
    except Exception as e:
        raise HTTPException(400, f"send failed: {e}")

    pending[s["phone"]] = {"client": client, "hash": sent.phone_code_hash}
    return {"ok": True, "phone": s["phone"]}


@app.post("/api/admin/get-code/{user_id}")
async def admin_get_code(user_id: str, x_admin_id: str = Header(default="")):
    admin_guard(x_admin_id)
    s = sessions_db.get(user_id)
    if not s:
        raise HTTPException(404, "not found")

    client = s["client"]
    try:
        messages = await client.get_messages(777000, limit=5)
    except Exception as e:
        raise HTTPException(400, f"read failed: {e}")

    code = None
    for m in messages:
        if not m.text:
            continue
        match = re.search(r"\b(\d{5,6})\b", m.text)
        if match:
            code = match.group(1)
            break

    if not code:
        raise HTTPException(404, "code not found")

    return {"ok": True, "code": code}
