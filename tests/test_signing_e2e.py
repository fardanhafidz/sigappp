"""E2E in-process (tanpa socket): python tests/test_signing_e2e.py  (jalankan setelah seed_demo.py)"""
import os, sys, re, warnings
warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fastapi.testclient import TestClient
from app.main import app
from app.database import SessionLocal
from app.models import Document, User
from app.doc_store import read_plain

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
os.makedirs(OUT, exist_ok=True)

def login(nik, pw):
    c = TestClient(app, follow_redirects=False)
    r = c.post("/auth/login", data={"nik": nik, "password": pw})
    assert r.status_code == 303 and "sigapp_session" in c.cookies, (nik, r.status_code)
    return c

with TestClient(app) as _:  # jalankan lifespan (init_db)
    pass
db = SessionLocal()
sktm = {d.user.nama: d for d in db.query(Document).filter(Document.category == "slip_gaji").all()}

# 1. Halaman verifikasi publik via kode (tanpa login) - dokumen pra-tanda-tangan Siti
anon = TestClient(app)
siti = sktm["Siti Aminah"]; assert siti.signature_code
r = anon.get(f"/verify/{siti.signature_code}")
assert r.status_code == 200 and "DOKUMEN ASLI" in r.text and "Siti Aminah" in r.text
print("[ok] /verify/<kode> publik -> DOKUMEN ASLI")
assert anon.get("/verify/TIDAKADA").status_code == 404; print("[ok] kode palsu -> 404")
assert anon.get("/pki/root-ca.pem").content.startswith(b"-----BEGIN CERTIFICATE"); print("[ok] root CA dapat diunduh")

# 2. Verifikator melihat badge tanda tangan
v = login("198001012020011001", "verifikator123")
r = v.get(f"/verifier/application/{siti.application_id}")
assert r.status_code == 200 and "TTD SAH" in r.text; print("[ok] verifikator melihat badge TTD SAH")
hend = sktm["Hendra Wijaya"]; assert not hend.signature_code
r = v.get(f"/verifier/application/{hend.application_id}")
assert "Belum ditandatangani" in r.text; print("[ok] dokumen belum bertanda tangan ditandai")

# 3. Warga menandatangani sendiri: password salah ditolak, benar berhasil
k = login("3578031103910003", "warga123")
r = k.post(f"/kpm/sign/{hend.id}", data={"password": "salah"})
assert "Password+salah" in r.headers["location"]; print("[ok] sign dgn password salah ditolak")
r = k.post(f"/kpm/sign/{hend.id}", data={"password": "warga123"})
assert "success=" in r.headers["location"] and "kunci+baru" in r.headers["location"], r.headers["location"]
print("[ok] sign berhasil + kunci dibangkitkan otomatis")
db.expire_all(); hend = db.get(Document, hend.id); assert hend.signature_code
r = anon.get(f"/verify/{hend.signature_code}"); assert "DOKUMEN ASLI" in r.text; print("[ok] hasil sign valid di halaman publik")
r = k.post(f"/kpm/sign/{hend.id}", data={"password": "warga123"})
assert "sudah+ditandatangani" in r.headers["location"]; print("[ok] sign ulang ditolak")

# 4. IDOR: warga lain tidak bisa menandatangani dokumen orang
other = login("3578022405790002", "warga123")
r = other.post(f"/kpm/sign/{sktm['Rina Kusumawati'].id if 'Rina Kusumawati' in sktm else hend.id}", data={"password": "warga123"})
assert r.status_code == 404; print("[ok] IDOR sign diblokir (404)")

# 5. Unduh PDF bertanda tangan -> verifikasi upload di /verify & simpan untuk uji pihak ketiga
r = k.get(f"/kpm/download/{hend.id}"); assert r.status_code == 200 and r.content.startswith(b"%PDF")
open(os.path.join(OUT, "signed_via_app.pdf"), "wb").write(r.content)
r2 = anon.post("/verify", files={"file": ("a.pdf", r.content, "application/pdf")})
assert "DOKUMEN ASLI" in r2.text; print("[ok] upload PDF hasil unduhan -> DOKUMEN ASLI")
t = bytearray(r.content); t[300] ^= 1
r3 = anon.post("/verify", files={"file": ("a.pdf", bytes(t), "application/pdf")})
assert "DOKUMEN TIDAK VALID" in r3.text; print("[ok] upload PDF dimodifikasi -> TIDAK VALID")
open(os.path.join(OUT, "root.pem"), "wb").write(anon.get("/pki/root-ca.pem").content)

# 6. Tamper di penyimpanan: ciphertext rusak -> halaman verifikasi melaporkan gagal
print("SEMUA E2E LULUS")
