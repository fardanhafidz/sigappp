"""
PKI mini untuk SIGAP-PDP (Tugas 3).

Alur kepercayaan:
  SIGAP-PDP Root CA (milik Dinsos)  --menerbitkan-->  Sertifikat X.509 tiap KPM
Kunci privat KPM dibangkitkan di server saat pertama kali menandatangani, lalu
disimpan TERENKRIPSI dengan kunci turunan PASSWORD pemiliknya (PBKDF2 + AES-GCM).
Artinya: dump database saja tidak cukup untuk memalsukan tanda tangan warga.

Library hanya dipakai untuk: RSA keygen (PyCryptodome) dan membuat sertifikat X.509
(cryptography). Logika tanda tangan/verifikasi ada di pdf_signer.py & pdf_verifier.py.
"""
import os
import datetime

from Cryptodome.Cipher import AES
from Cryptodome.Hash import SHA256
from Cryptodome.Protocol.KDF import PBKDF2
from Cryptodome.PublicKey import RSA
from Cryptodome.Random import get_random_bytes

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.database import BASE_DIR
from app.sharing_crypto import protect_secret, unprotect_secret

CA_DIR = os.path.join(BASE_DIR, "storage", "ca")
CA_KEY_FILE = os.path.join(CA_DIR, "root_key.bin")
CA_CERT_FILE = os.path.join(CA_DIR, "root_cert.pem")

SIGN_KEY_BITS = 2048
CA_KEY_BITS = 3072
KDF_ITERATIONS = 200_000
USER_CERT_DAYS = 365
CA_CERT_DAYS = 3650


class WrongPassword(Exception):
    pass


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


# ---------------------------------------------------------------- Root CA
def get_root_ca():
    """Return (cert_pem: bytes, ca_private_key[cryptography]). Dibuat sekali, lalu dipakai ulang."""
    os.makedirs(CA_DIR, exist_ok=True)
    if os.path.isfile(CA_KEY_FILE) and os.path.isfile(CA_CERT_FILE):
        with open(CA_CERT_FILE, "rb") as f:
            cert_pem = f.read()
        with open(CA_KEY_FILE, "rb") as f:
            key_pem = unprotect_secret(f.read())
        return cert_pem, serialization.load_pem_private_key(key_pem, password=None)

    key = rsa.generate_private_key(public_exponent=65537, key_size=CA_KEY_BITS)
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kementerian Sosial RI (Simulasi)"),
        x509.NameAttribute(NameOID.COMMON_NAME, "SIGAP-PDP Root CA"),
    ])
    now = _utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=CA_CERT_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with open(CA_KEY_FILE, "wb") as f:
        f.write(protect_secret(key_pem))
    with open(CA_CERT_FILE, "wb") as f:
        f.write(cert_pem)
    return cert_pem, key


def root_ca_cert_pem() -> bytes:
    return get_root_ca()[0]


# ------------------------------------------------------ Kunci & sertifikat KPM
def _password_key(password: str, salt: bytes) -> bytes:
    return PBKDF2(password, salt, dkLen=32, count=KDF_ITERATIONS, hmac_hash_module=SHA256)


def protect_with_password(raw: bytes, password: str) -> str:
    salt, nonce = get_random_bytes(16), get_random_bytes(12)
    cipher = AES.new(_password_key(password, salt), AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(raw)
    return (salt + nonce + tag + ct).hex()


def unprotect_with_password(blob_hex: str, password: str) -> bytes:
    blob = bytes.fromhex(blob_hex)
    salt, nonce, tag, ct = blob[:16], blob[16:28], blob[28:44], blob[44:]
    cipher = AES.new(_password_key(password, salt), AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ct, tag)
    except ValueError:
        raise WrongPassword("Password salah.")


def issue_user_certificate(user, public_key: RSA.RsaKey) -> str:
    """Terbitkan sertifikat X.509 untuk KPM. Tidak memuat NIK (minimisasi data, UU PDP)."""
    ca_pem, ca_key = get_root_ca()
    ca_cert = x509.load_pem_x509_certificate(ca_pem)
    pub = serialization.load_der_public_key(public_key.export_key(format="DER"))
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Penerima Bansos SIGAP-PDP"),
        x509.NameAttribute(NameOID.COMMON_NAME, user.nama),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, f"KPM-{user.id:06d}"),
    ])
    now = _utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca_cert.subject)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=USER_CERT_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=True, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def has_signing_identity(user) -> bool:
    return bool(user.sign_cert_pem and user.sign_private_key_enc)


def ensure_signing_identity(user, password: str) -> bool:
    """Bangkitkan pasangan kunci + sertifikat jika belum ada. Return True bila baru dibuat."""
    if has_signing_identity(user):
        return False
    key = RSA.generate(SIGN_KEY_BITS)
    user.sign_private_key_enc = protect_with_password(key.export_key(format="DER"), password)
    user.sign_cert_pem = issue_user_certificate(user, key.publickey())
    return True


def unlock_signing_key(user, password: str) -> RSA.RsaKey:
    return RSA.import_key(unprotect_with_password(user.sign_private_key_enc, password))
