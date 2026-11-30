"""Helper baca/tulis berkas terenkripsi milik seorang user (dipakai fitur tanda tangan & verifikasi)."""
import os
from app.database import BASE_DIR
from app.crypto_engine import (
    get_user_cipher_key, encrypt_aes_256_cbc, decrypt_aes_256_cbc, encrypt_des_cbc, decrypt_des_cbc,
    encrypt_rc4, decrypt_rc4, compute_sha256, verify_sha256,
)


def read_plain(doc, owner) -> bytes:
    """Dekripsi dokumen + cek SHA-256 (lossless). Raise ValueError bila gagal."""
    path = os.path.join(BASE_DIR, doc.file_path)
    if not os.path.isfile(path):
        raise ValueError("File terenkripsi tidak ditemukan di disk.")
    with open(path, "rb") as f:
        ct = f.read()
    iv = bytes.fromhex(doc.iv_hex)
    if "AES" in doc.cipher_used:
        plain = decrypt_aes_256_cbc(ct, get_user_cipher_key(owner.nik, owner.kdf_salt, "AES-256-CBC"), iv)
    elif "DES" in doc.cipher_used:
        plain = decrypt_des_cbc(ct, get_user_cipher_key(owner.nik, owner.kdf_salt, "DES-CBC"), iv)
    elif "RC4" in doc.cipher_used:
        plain = decrypt_rc4(ct, get_user_cipher_key(owner.nik, owner.kdf_salt, "RC4"), iv)
    else:
        raise ValueError("Cipher tidak dikenal.")
    if not verify_sha256(plain, doc.sha256_hash):
        raise ValueError("Integritas SHA-256 gagal: berkas rusak/dimodifikasi.")
    return plain


def write_plain(doc, owner, plain: bytes) -> None:
    """Enkripsi ulang (IV/nonce baru) dan timpa berkas; perbarui metadata."""
    if "AES" in doc.cipher_used:
        ct, iv = encrypt_aes_256_cbc(plain, get_user_cipher_key(owner.nik, owner.kdf_salt, "AES-256-CBC"))
    elif "DES" in doc.cipher_used:
        ct, iv = encrypt_des_cbc(plain, get_user_cipher_key(owner.nik, owner.kdf_salt, "DES-CBC"))
    elif "RC4" in doc.cipher_used:
        ct, iv = encrypt_rc4(plain, get_user_cipher_key(owner.nik, owner.kdf_salt, "RC4"))
    else:
        raise ValueError("Cipher tidak dikenal.")
    with open(os.path.join(BASE_DIR, doc.file_path), "wb") as f:
        f.write(ct)
    doc.iv_hex = iv.hex()
    doc.sha256_hash = compute_sha256(plain)
    doc.file_size = len(plain)


def is_pdf(doc) -> bool:
    return doc.original_filename.lower().endswith(".pdf") or doc.mime_type == "application/pdf"
