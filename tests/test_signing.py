"""Tes tanda tangan digital PDF. Jalankan: python tests/test_signing.py"""
import os, sys, tempfile, types, re

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import pki
_tmp = tempfile.mkdtemp()
pki.CA_DIR = _tmp
pki.CA_KEY_FILE = os.path.join(_tmp, "k.bin")
pki.CA_CERT_FILE = os.path.join(_tmp, "c.pem")

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import serialization
from app.pdf_signer import sign_pdf, SigningError
from app.pdf_verifier import verify_pdf, VALID, MODIFIED, UNTRUSTED, NO_SIGNATURE, INVALID

PDF = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "demo_files", "SKTM_Rina_Kusumawati.pdf")
raw = open(PDF, "rb").read()
user = types.SimpleNamespace(id=7, nama="Rina Kusumawati", sign_cert_pem=None, sign_private_key_enc=None)

assert pki.ensure_signing_identity(user, "warga123") is True
assert pki.ensure_signing_identity(user, "warga123") is False
key = pki.unlock_signing_key(user, "warga123")
try:
    pki.unlock_signing_key(user, "salah"); raise SystemExit("password salah harusnya ditolak")
except pki.WrongPassword:
    print("[ok] password salah ditolak")

ca_pem = pki.root_ca_cert_pem()
ca_der = cx509.load_pem_x509_certificate(ca_pem).public_bytes(serialization.Encoding.DER)
signed = sign_pdf(raw, key, user.sign_cert_pem, ca_pem, user.nama, "ABCD1234EFGH5678", "http://localhost:8000/verify/ABCD1234EFGH5678")
open(os.path.join(_tmp, "signed.pdf"), "wb").write(signed)
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
os.makedirs(OUT, exist_ok=True)
open(os.path.join(OUT, "signed.pdf"), "wb").write(signed)
open(os.path.join(OUT, "root.pem"), "wb").write(ca_pem)
print("hasil ->", OUT)

def status(b, **kw): return verify_pdf(b, ca_der, **kw)

r = status(signed); assert r.status == VALID, r.as_dict(); print("[ok] valid:", r.signer, r.signing_time)
assert status(raw).status == NO_SIGNATURE; print("[ok] PDF tanpa tanda tangan terdeteksi")

# 1 byte diubah di isi dokumen
i = signed.index(b"%PDF") + 200
t = bytearray(signed); t[i] ^= 0x01
assert status(bytes(t)).status == MODIFIED; print("[ok] ubah 1 byte -> MODIFIED")

# konten ditambah setelah tanda tangan (incremental update attack)
assert status(signed + b"\n%% injected\n").status == MODIFIED; print("[ok] append konten -> MODIFIED")

# signature di-copy ke dokumen lain (isi lain, signature sama)
other = raw.replace(b"Rina", b"Budi", 1) if b"Rina" in raw else raw + b"x"
m = re.search(rb"/Contents\s*<([0-9A-Fa-f]+)>", signed)
forged = sign_pdf(other, key, user.sign_cert_pem, ca_pem, user.nama, "X", "http://x")
f2 = re.sub(rb"(/Contents\s*<)[0-9A-Fa-f]+(>)", lambda mm: mm.group(1) + m.group(1) + mm.group(2), forged)
assert status(f2).status != VALID; print("[ok] signature dicangkok ke dokumen lain ->", status(f2).status)

# cert pin: harus sama dengan DB
assert status(signed, expected_cert_sha256="00" * 32).status == UNTRUSTED; print("[ok] sertifikat tidak cocok pin -> UNTRUSTED")

# CA lain tidak dipercaya
other_ca = os.path.join(tempfile.mkdtemp(), "x"); os.makedirs(other_ca)
pki.CA_DIR = other_ca; pki.CA_KEY_FILE = os.path.join(other_ca, "k"); pki.CA_CERT_FILE = os.path.join(other_ca, "c")
rogue_der = cx509.load_pem_x509_certificate(pki.root_ca_cert_pem()).public_bytes(serialization.Encoding.DER)
assert verify_pdf(signed, rogue_der).status == UNTRUSTED; print("[ok] root CA asing -> UNTRUSTED")

# tidak boleh tanda tangan dua kali / PDF palsu
try: sign_pdf(signed, key, user.sign_cert_pem, ca_pem, "x", "c", "u"); raise SystemExit("harusnya ditolak")
except SigningError: print("[ok] double-sign ditolak")
try: sign_pdf(b"bukan pdf", key, user.sign_cert_pem, ca_pem, "x", "c", "u"); raise SystemExit("harusnya ditolak")
except SigningError: print("[ok] non-PDF ditolak")
print("SEMUA TES LULUS")
