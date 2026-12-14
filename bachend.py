# backend.py
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from telethon import TelegramClient
from telethon.errors import SessionPasswordNeededError

API_ID = 35377121
API_HASH = "e95a3c26682745bda759e8b04c3c566d"

os.makedirs("sessions", exist_ok=True)

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

pending = {}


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
    pending[p.phone] = (client, sent.phone_code_hash)
    return {"ok": True}


@app.post("/api/verify-code")
async def verify_code(c: Code):
    client, h = pending[c.phone]
    try:
        await client.sign_in(phone=c.phone, code=c.code, phone_code_hash=h)
    except SessionPasswordNeededError:
        return {"ok": True, "needPassword": True}
    await client.disconnect()
    pending.pop(c.phone, None)
    return {"ok": True, "needPassword": False}


@app.post("/api/verify-password")
async def verify_password(p: Pass):
    client, _ = pending[p.phone]
    await client.sign_in(password=p.password)
    await client.disconnect()
    pending.pop(p.phone, None)
    return {"ok": True}