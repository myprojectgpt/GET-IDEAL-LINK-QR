import os

filepath = "web/upi_runner.py"

if not os.path.exists(filepath):
    print("File tidak ditemukan!")
    exit()

with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()

old_block = """        upi_uri = _find_upi_uri(matches)
        qr_image_url = _find_qr_image_url(matches)
        qr_expires_at = _find_qr_expires_at(matches)
        payment_link = _find_hosted_instructions_url(matches)"""

new_block = """        upi_uri = _find_upi_uri(matches)
        qr_image_url = _find_qr_image_url(matches)
        qr_expires_at = _find_qr_expires_at(matches)
        payment_link = _find_hosted_instructions_url(matches)

        # Otomatis pecah link pm-redirects menjadi tx.ideal.nl murni
        if payment_link and payment_link.startswith("https://pm-redirects.stripe.com"):
            try:
                import urllib.parse
                _safe_log(_fmt_step("qr", "resolve", "info", "mengekstrak link iDEAL murni..."))
                
                # Menggunakan sess (curl_cffi) tanpa mengikuti redirect (allow_redirects=False) untuk mendapat URL asli
                resp_redirect = await sess.get(payment_link, allow_redirects=False, timeout=15)
                loc = resp_redirect.headers.get("Location") or resp_redirect.headers.get("location")
                
                if loc:
                    # Jika dialihkan ke pay.ideal.nl, decode komponen URL-nya
                    if loc.startswith("https://pay.ideal.nl/transactions/"):
                        encoded_part = loc.replace("https://pay.ideal.nl/transactions/", "")
                        decoded_url = urllib.parse.unquote(encoded_part)
                        if decoded_url.startswith("https://tx.ideal.nl"):
                            # Ubah menjadi huruf besar semua sesuai standar bank
                            payment_link = decoded_url.upper() 
                    elif loc.startswith("https://tx.ideal.nl"):
                        payment_link = loc.upper()
                    else:
                        payment_link = loc
                        
                _safe_log(_fmt_step("qr", "resolve", "ok", "berhasil mengekstrak link iDEAL asli"))
            except Exception as e:
                _safe_log(_fmt_step("qr", "resolve", "warn", f"gagal ekstrak link redirect: {e}"))"""

if "mengekstrak link iDEAL murni" not in content:
    content = content.replace(old_block, new_block)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    print("Berhasil! Script UPI QR Runner kini akan otomatis memecah link pm-redirects menjadi link tx.ideal.nl murni.")
else:
    print("Kode pemecah link iDEAL sudah terpasang sebelumnya.")