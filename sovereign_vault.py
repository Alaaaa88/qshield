#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sovereign Vault — خزنة ملفات حقيقية، مو محاكاة.
Alaa Aljohani (@Alaaaa88)

تشفير فعلي لملفاتك: ChaCha20-Poly1305 (RFC 8439) بمفتاح 256-بت
مشتق بـ scrypt من كلمة المرور، وبصمة SHA3-256 للتحقق.
الخوارزميات المتماثلة بمفاتيح 256-بت تبقى قوية أمام Grover
(الأمان الفعّال ~128-بت)، فهذي طبقة دفاع حقيقية اليوم،
وبنية الملف جاهزة لاستبدال تبادل المفاتيح بـ ML-KEM لاحقًا.

الاستخدام:
  python3 sovereign_vault.py encrypt ملف.pdf
  python3 sovereign_vault.py decrypt ملف.pdf.svlt
  python3 sovereign_vault.py selftest
"""
import hashlib, hmac, os, struct, sys, getpass

MAGIC = b"SVLT2"
# بصمة آلاء داخل كل ملف مشفر
ALAA_FINGERPRINT = "d9dfdf00b339930d035c0ddec204568f8d95d5261c0505a91f0010788749e7af"

def _rotl(v, c): return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))

def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)

def chacha20_block(key, counter, nonce):
    const = b"expand 32-byte k"
    state = list(struct.unpack("<4I", const) + struct.unpack("<8I", key)
                 + (counter,) + struct.unpack("<3I", nonce))
    work = state[:]
    for _ in range(10):
        _qr(work,0,4,8,12); _qr(work,1,5,9,13); _qr(work,2,6,10,14); _qr(work,3,7,11,15)
        _qr(work,0,5,10,15); _qr(work,1,6,11,12); _qr(work,2,7,8,13); _qr(work,3,4,9,14)
    return struct.pack("<16I", *[ (a+b) & 0xFFFFFFFF for a,b in zip(work,state)])

def chacha20_xor(key, nonce, data, counter=1):
    out = bytearray()
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter, nonce); counter += 1
        chunk = data[i:i+64]
        out += bytes(a ^ b for a, b in zip(chunk, block))
    return bytes(out)

def _clamp(r): return r & 0x0ffffffc0ffffffc0ffffffc0fffffff

def poly1305_mac(msg, key):
    r = _clamp(int.from_bytes(key[:16], "little"))
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5; acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i:i+16]
        n = int.from_bytes(chunk, "little") + (1 << (8 * len(chunk)))
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")

def _pad16(x): return b"\x00" * ((16 - len(x) % 16) % 16)

def aead_encrypt(key, nonce, plaintext, aad=b""):
    poly_key = chacha20_block(key, 0, nonce)[:32]
    ciphertext = chacha20_xor(key, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext) \
        + struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ciphertext))
    return ciphertext, poly1305_mac(mac_data, poly_key)

def aead_decrypt(key, nonce, ciphertext, tag, aad=b""):
    poly_key = chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext) \
        + struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ciphertext))
    if not hmac.compare_digest(poly1305_mac(mac_data, poly_key), tag):
        raise ValueError("فشل التحقق: كلمة المرور غلط أو الملف تعرّض لعبث")
    return chacha20_xor(key, nonce, ciphertext)

def derive_key(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, dklen=32, maxmem=64*1024*1024)

def _audit(action, path):
    """سجل تدقيق بسلسلة هاش: أي عبث بالسجل ينكشف."""
    import datetime
    log = os.path.expanduser("~/.sovereign_vault_audit.log")
    prev = "0" * 64
    if os.path.exists(log):
        lines = open(log, encoding="utf-8").read().strip().splitlines()
        if lines: prev = lines[-1].split("|")[-1]
    entry = f"{datetime.datetime.now().isoformat()}|{action}|{os.path.basename(path)}|{ALAA_FINGERPRINT[:16]}"
    h = hashlib.sha3_256((prev + entry).encode()).hexdigest()
    with open(log, "a", encoding="utf-8") as f: f.write(entry + "|" + h + "\n")
    return h

def encrypt_file(path, password):
    if len(password) < 12:
        print("⚠️ كلمة مرور قصيرة — 12 حرفًا فأكثر أقوى بكثير")
    data = open(path, "rb").read()
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_key(password, salt)
    commitment = hashlib.sha3_256(b"key-commitment:" + key).digest()
    header = MAGIC + salt + nonce + hashlib.sha3_256(data).digest() + commitment
    ct, tag = aead_encrypt(key, nonce, data, aad=header)
    out = path + ".svlt"
    tmp = out + ".tmp"; open(tmp, "wb").write(header + tag + ct); os.replace(tmp, out)
    _audit("encrypt", path)
    return out

def decrypt_file(path, password):
    blob = open(path, "rb").read()
    if blob[:5] != MAGIC: raise ValueError("مو ملف Sovereign Vault")
    salt, nonce, digest = blob[5:21], blob[21:33], blob[33:65]
    commitment, tag, ct = blob[65:97], blob[97:113], blob[113:]
    key = derive_key(password, salt)
    if not hmac.compare_digest(hashlib.sha3_256(b"key-commitment:" + key).digest(), commitment):
        raise ValueError("كلمة المرور غلط — التزام المفتاح ما تطابق")
    data = aead_decrypt(key, nonce, ct, tag, aad=blob[:97])
    if hashlib.sha3_256(data).digest() != digest:
        raise ValueError("بصمة SHA3-256 ما تطابقت")
    out = path[:-5] if path.endswith(".svlt") else path + ".out"
    tmp = out + ".tmp"; open(tmp, "wb").write(data); os.replace(tmp, out)
    _audit("decrypt", path)
    return out

def selftest():
    # RFC 8439 AEAD test vector
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f"
                        "909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    ct, tag = aead_encrypt(key, nonce, pt, aad)
    assert tag.hex() == "1ae10b594f09e26a7e902ecbd0600691", tag.hex()
    assert aead_decrypt(key, nonce, ct, tag, aad) == pt
    try:
        aead_decrypt(key, nonce, ct[:-1] + bytes([ct[-1] ^ 1]), tag, aad)
        raise AssertionError("العبث ما انكشف!")
    except ValueError:
        pass
    print("selftest: RFC 8439 vector ✅ | roundtrip ✅ | tamper detection ✅")

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "selftest":
        selftest(); sys.exit(0)
    if len(sys.argv) != 3 or sys.argv[1] not in ("encrypt", "decrypt"):
        print(__doc__); sys.exit(1)
    pw = getpass.getpass("كلمة المرور: ")
    fn = encrypt_file if sys.argv[1] == "encrypt" else decrypt_file
    print("تم:", fn(sys.argv[2], pw))
