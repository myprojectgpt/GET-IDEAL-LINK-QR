import asyncio
import httpx
import json
import uuid
import os
import sys
from pathlib import Path

# Memastikan script bisa membaca modul aplikasi dari folder saat ini
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import web.upi_runner
from web.upi_runner import run_upi_qr_probe
from session_phase import get_session_pure_request

# Memutar proxy QR setiap 2x percobaan
web.upi_runner.APPROVE_PROXY_BATCH = 2

# === GANTI DENGAN MILIK ANDA ===
BOT_TOKEN = "8962453099:AAGBRuPrI1bp5cFjw11BHVgZ-AoXagv3FVo"
ADMIN_CHAT_ID = "8254051168"
# ===============================

API_URL = f"https://api.telegram.org/bot{BOT_TOKEN}"
DATA_FILE = "bot_data.json"

# Penyimpan jumlah tugas yang sedang berjalan untuk setiap user
active_jobs = {}

def load_data():
    if Path(DATA_FILE).exists():
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

def save_data(data):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

async def send_message(chat_id, text, reply_to=None):
    async with httpx.AsyncClient() as client:
        payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
        if reply_to:
            payload["reply_to_message_id"] = reply_to
        await client.post(f"{API_URL}/sendMessage", json=payload)

async def send_photo(chat_id, photo_path, caption, reply_to=None):
    async with httpx.AsyncClient() as client:
        with open(photo_path, "rb") as f:
            files = {"photo": f}
            data = {"chat_id": chat_id, "caption": caption, "parse_mode": "HTML"}
            if reply_to:
                data["reply_to_message_id"] = reply_to
            await client.post(f"{API_URL}/sendPhoto", data=data, files=files, timeout=60.0)

async def process_job(chat_id, message_id, text, login_proxy, qr_proxies):
    # Menambah counter tugas yang sedang berjalan untuk user ini
    active_jobs[chat_id] = active_jobs.get(chat_id, 0) + 1

    try:
        parts = [p.strip() for p in text.split("|")]
        email = parts[0]
        password = parts[1]
        secret = parts[2] if len(parts) >= 3 and parts[2] else None
        voucher = parts[3] if len(parts) >= 4 and parts[3] else ""

        plan_name = f"ChatGPT Go (Voucher: {voucher})" if voucher else "ChatGPT Plus"
        await send_message(chat_id, f"⏳ Memproses tagihan <b>{plan_name}</b> untuk <b>{email}</b>...\n<i>Mohon tunggu sekitar 1-3 menit.</i>", reply_to=message_id)

        qr_dir = Path("runtime/upi_qr")
        qr_dir.mkdir(parents=True, exist_ok=True)
        out_path = qr_dir / f"{uuid.uuid4().hex[:8]}.png"

        def bot_log(msg):
            print(f"[Chat:{chat_id} | {email}] {msg}")

        async def custom_login_fn(*, force_fresh=False, proxy=None):
            bot_log(f"Login memakai: {'Proxy ' + login_proxy if login_proxy else 'IP Direct (Tanpa Proxy)'}")
            return await get_session_pure_request(
                email=email, password=password, secret=secret, proxy=login_proxy, log=bot_log
            )

        result = await run_upi_qr_probe(
            email=email, password=password, secret=secret, voucher=voucher,
            proxy_pool=qr_proxies, approve_retries=500, qr_out_path=out_path,
            log=bot_log, restart_threshold=1, max_restarts=500,
            proxy_from_step=3, login_fn=custom_login_fn
        )

        if result.ok and result.qr_path:
            caption = f"🟢 <b>iDEAL QR — {plan_name} (NL)</b>\nEmail: {email}\nStatus: APPROVED ✅\n"
            if result.payment_link:
                caption += f"\n💳 <a href='{result.payment_link}'>Buka Link Pembayaran (Klik)</a>"
            await send_photo(chat_id, result.qr_path, caption, reply_to=message_id)
            combo_text = f"<tg-spoiler><code>{text}</code></tg-spoiler>"
            await send_message(chat_id, combo_text, reply_to=message_id)
        else:
            await send_message(chat_id, f"❌ <b>Gagal:</b>\n{result.error or result.qr_reason}", reply_to=message_id)
    except Exception as e:
        await send_message(chat_id, f"❌ <b>Kesalahan Fatal:</b>\n{e}", reply_to=message_id)
    finally:
        # Mengurangi counter setelah pekerjaan selesai / gagal
        active_jobs[chat_id] -= 1
        if active_jobs[chat_id] < 0:
            active_jobs[chat_id] = 0
async def main():
    print("Bot Telegram Publik (Dengan Limit) Siap & Berjalan!")
    offset = 0
    user_data = load_data()

    async with httpx.AsyncClient(timeout=30.0) as client:
        while True:
            try:
                resp = await client.get(f"{API_URL}/getUpdates", params={"offset": offset, "timeout": 20})
                if resp.status_code != 200:
                    await asyncio.sleep(5)
                    continue
                    
                updates = resp.json().get("result", [])
                
                for update in updates:
                    offset = update["update_id"] + 1
                    msg = update.get("message")
                    
                    if not msg or "text" not in msg:
                        continue
                        
                    chat_id = str(msg["chat"]["id"])
                    msg_id = msg["message_id"]
                    text = msg["text"].strip()

                    # Mendaftarkan setiap user baru (Default batas: 3)
                    if chat_id not in user_data:
                        print(f"Pengguna Baru Bergabung: {chat_id}")
                        user_data[chat_id] = {"login_proxy": None, "qr_proxies": [], "limit": 3}
                        save_data(user_data)

                    # ----- PERINTAH KHUSUS ADMIN -----
                    if chat_id == str(ADMIN_CHAT_ID):
                        if text.startswith("/setlimit "):
                            parts = text.split(" ")
                            if len(parts) == 3:
                                target_id = parts[1]
                                try:
                                    new_limit = int(parts[2])
                                    if target_id in user_data:
                                        user_data[target_id]["limit"] = new_limit
                                        save_data(user_data)
                                        await send_message(chat_id, f"✅ Batas untuk {target_id} diubah menjadi {new_limit} tugas bersamaan.")
                                    else:
                                        await send_message(chat_id, "❌ User ID tersebut belum terdaftar.")
                                except ValueError:
                                    await send_message(chat_id, "❌ Limit harus berupa angka!")
                            else:
                                await send_message(chat_id, "⚠️ Format: <code>/setlimit Chat_ID Jumlah</code>\nContoh: <code>/setlimit 123456789 5</code>")
                            continue
                            
                        if text == "/users":
                            user_list = "👥 <b>Daftar Pengguna:</b>\n"
                            for uid, data in user_data.items():
                                limit = data.get("limit", 3)
                                aktif = active_jobs.get(uid, 0)
                                user_list += f"ID: <code>{uid}</code> | Limit: {limit} | Sedang Jalan: {aktif}\n"
                            await send_message(chat_id, user_list)
                            continue

                    # ----- PERINTAH PENGGUNA UMUM -----
                    if text == "/start":
                        limit_user = user_data[chat_id].get("limit", 3)
                        welcome = (
                            "👋 <b>Bot iDEAL Multi-Proxy</b>\n\n"
                            f"⚙️ <i>Anda diizinkan memproses maksimal <b>{limit_user} akun</b> secara bersamaan.</i>\n\n"
                            "<b>1️⃣ Set Proxy Login Pribadi:</b>\n<code>/setlogin http://user:pass@host:port</code>\n\n"
                            "<b>2️⃣ Set Proxy QR iDEAL:</b>\n<code>/setqr http://proxy1 http://proxy2</code>\n\n"
                            "<b>3️⃣ Cek / Hapus Proxy:</b>\n<code>/myproxy</code> atau <code>/delproxy</code>\n\n"
                            "<b>▶️ Eksekusi Akun:</b>\nKirim format <code>email|pass|secret</code> atau <code>email|pass|secret|voucher</code>"
                        )
                        await send_message(chat_id, welcome)
                        continue
                        
                    if text.startswith("/setlogin "):
                        proxy_url = text.split(" ", 1)[1].strip()
                        user_data[chat_id]["login_proxy"] = proxy_url
                        save_data(user_data)
                        await send_message(chat_id, f"✅ <b>Proxy Login disimpan:</b>\n<code>{proxy_url}</code>")
                        continue

                    if text.startswith("/setqr "):
                        raw_proxies = text.split(" ", 1)[1].replace("\\n", " ").split()
                        valid_proxies = [p.strip() for p in raw_proxies if p.strip()]
                        user_data[chat_id]["qr_proxies"] = valid_proxies
                        save_data(user_data)
                        proxy_list_text = "\n".join(valid_proxies)
                        await send_message(chat_id, f"✅ <b>Disimpan {len(valid_proxies)} Proxy QR iDEAL!</b>\n{proxy_list_text}")
                        continue
                        
                    if text == "/myproxy":
                        p_log = user_data[chat_id].get("login_proxy") or "Direct (IP Server)"
                        p_qr = user_data[chat_id].get("qr_proxies", [])
                        qr_txt = "\n".join(p_qr) if p_qr else "Kosong (Direct)"
                        await send_message(chat_id, f"🌐 <b>Info Proxy Anda:</b>\n\n<b>Login Proxy:</b>\n<code>{p_log}</code>\n\n<b>QR Proxies:</b>\n<code>{qr_txt}</code>")
                        continue
                        
                    if text == "/delproxy":
                        old_limit = user_data[chat_id].get("limit", 3)
                        user_data[chat_id] = {"login_proxy": None, "qr_proxies": [], "limit": old_limit}
                        save_data(user_data)
                        await send_message(chat_id, "🗑️ Konfigurasi proxy dibersihkan.")
                        continue

                    if "|" in text and "@" in text:
                        # PENGECEKAN LIMIT / BATAS TUGAS
                        current_active = active_jobs.get(chat_id, 0)
                        user_limit = user_data[chat_id].get("limit", 3)
                        
                        if current_active >= user_limit:
                            await send_message(chat_id, f"⛔ <b>Batas Maksimal Tercapai!</b>\nAnda hanya diizinkan menjalankan maksimal <b>{user_limit}</b> tugas secara bersamaan. Silakan tunggu tugas sebelumnya selesai.", reply_to=msg_id)
                            continue
                            
                        login_px = user_data[chat_id].get("login_proxy")
                        qr_pxs = user_data[chat_id].get("qr_proxies", [])
                        asyncio.create_task(process_job(chat_id, msg_id, text, login_px, qr_pxs))
                        continue
                        
                    await send_message(chat_id, "⚠️ Format pesan tidak dikenali. Ketik /start.", reply_to=msg_id)
                        
            except Exception as e:
                print(f"Polling error: {e}")
                await asyncio.sleep(5)

if __name__ == "__main__":
    asyncio.run(main())