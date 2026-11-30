"""Route tanda tangan digital PDF: tanda tangani (KPM), verifikasi publik (halaman/QR/upload), unduh Root CA."""
import os
import secrets
from datetime import datetime

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Request, Depends, Form, File, UploadFile, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app import pki
from app.auth import get_current_user, verify_password
from app.database import get_db
from app.doc_store import read_plain, write_plain, is_pdf
from app.models import Document, User
from app.pdf_signer import sign_pdf, SigningError
from app.pdf_verifier import verify_pdf, VerifyResult, NO_SIGNATURE, INVALID
import hashlib

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")
MAX_UPLOAD_VERIFY = 15 * 1024 * 1024


def _root_der() -> bytes:
    return cx509.load_pem_x509_certificate(pki.root_ca_cert_pem()).public_bytes(serialization.Encoding.DER)


def _cert_fingerprint(pem: str | None) -> str | None:
    if not pem:
        return None
    der = cx509.load_pem_x509_certificate(pem.encode()).public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def verify_stored_document(doc: Document, owner: User) -> VerifyResult:
    """Dekripsi dokumen dari penyimpanan lalu verifikasi tanda tangannya (+ pin sertifikat terdaftar)."""
    try:
        plain = read_plain(doc, owner)
    except Exception as e:
        r = VerifyResult(status=INVALID)
        r.add("Berkas terenkripsi dapat dibaca & utuh", False, str(e))
        return r
    return verify_pdf(plain, _root_der(), expected_cert_sha256=_cert_fingerprint(owner.sign_cert_pem))


def _base_url(request: Request) -> str:
    return os.getenv("PUBLIC_BASE_URL", str(request.base_url)).rstrip("/")


# ------------------------------------------------------------------ KPM: tanda tangani
@router.post("/kpm/sign/{doc_id}")
async def sign_document(doc_id: int, request: Request, password: str = Form(...), db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user or user.role != "kpm":
        raise HTTPException(303, headers={"Location": "/auth/login?msg=Silakan+masuk"})
    back = "/kpm/dashboard"

    doc = db.query(Document).filter(Document.id == doc_id, Document.user_id == user.id).first()
    if not doc:
        raise HTTPException(404, "Dokumen tidak ditemukan atau akses ditolak.")
    if not is_pdf(doc):
        return RedirectResponse(f"{back}?error=Hanya+berkas+PDF+yang+dapat+ditandatangani", 303)
    if doc.signature_code:
        return RedirectResponse(f"{back}?error=Dokumen+ini+sudah+ditandatangani", 303)
    # Otorisasi ulang: user harus membuktikan kehendaknya dengan password.
    if not verify_password(password, user.hashed_password):
        return RedirectResponse(f"{back}?error=Password+salah.+Dokumen+tidak+ditandatangani", 303)

    try:
        plain = read_plain(doc, user)
        created = pki.ensure_signing_identity(user, password)
        rsa_key = pki.unlock_signing_key(user, password)
        code = secrets.token_hex(10).upper()
        signed = sign_pdf(
            plain, rsa_key, user.sign_cert_pem, pki.root_ca_cert_pem(),
            signer_name=user.nama, code=code, verify_url=f"{_base_url(request)}/verify/{code}",
        )
        write_plain(doc, user, signed)
        doc.signature_code = code
        doc.signed_at = datetime.utcnow()
        db.commit()
    except pki.WrongPassword:
        db.rollback()
        return RedirectResponse(f"{back}?error=Password+salah+untuk+membuka+kunci+privat", 303)
    except (SigningError, ValueError) as e:
        db.rollback()
        return RedirectResponse(f"{back}?error=Gagal+menandatangani:+{str(e).replace(' ', '+')}", 303)

    msg = "Dokumen+berhasil+ditandatangani+secara+digital"
    if created:
        msg += "+(pasangan+kunci+baru+dibuat+otomatis)"
    return RedirectResponse(f"{back}?success={msg}", 303)


# ------------------------------------------------------------------ Verifikasi publik
@router.get("/verify", response_class=HTMLResponse)
async def verify_home(request: Request):
    return templates.TemplateResponse(request=request, name="verify.html", context={"result": None, "mode": "home"})


@router.post("/verify", response_class=HTMLResponse)
async def verify_upload(request: Request, file: UploadFile = File(...)):
    data = await file.read()
    if len(data) > MAX_UPLOAD_VERIFY or not data.startswith(b"%PDF"):
        return templates.TemplateResponse(request=request, name="verify.html", context={
            "result": None, "mode": "home", "error": "Berkas harus PDF (maks 15 MB)."})
    result = verify_pdf(data, _root_der())
    return templates.TemplateResponse(request=request, name="verify.html", context={
        "result": result, "mode": "upload", "filename": file.filename})


@router.get("/verify/{code}", response_class=HTMLResponse)
async def verify_by_code(code: str, request: Request, db: Session = Depends(get_db)):
    doc = db.query(Document).filter(Document.signature_code == code.upper()).first()
    if not doc:
        return templates.TemplateResponse(request=request, name="verify.html", context={
            "result": None, "mode": "notfound", "code": code}, status_code=404)
    owner = db.query(User).filter(User.id == doc.user_id).first()
    result = verify_stored_document(doc, owner)
    return templates.TemplateResponse(request=request, name="verify.html", context={
        "result": result, "mode": "code", "code": doc.signature_code,
        "signed_at": doc.signed_at, "doc_hash": doc.sha256_hash})


@router.get("/pki/root-ca.pem")
async def download_root_ca():
    return Response(pki.root_ca_cert_pem(), media_type="application/x-pem-file",
                    headers={"Content-Disposition": "attachment; filename=SIGAP-PDP-Root-CA.pem"})
