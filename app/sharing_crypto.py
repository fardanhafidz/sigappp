"""Cryptographic helpers for SIGAP-PDP private-data sharing (demo implementation)."""
import os, hashlib, json
from Cryptodome.Cipher import AES, PKCS1_OAEP
from Cryptodome.PublicKey import RSA
from Cryptodome.Hash import SHA256
from app.crypto_engine import APP_MASTER_KEY

# Separate domain-derived master key for protecting private keys and stored share keys.
PROTECTION_KEY = hashlib.sha256((APP_MASTER_KEY + ":sigapp-sharing-v1").encode()).digest()

def protect_secret(data: bytes) -> bytes:
    nonce = os.urandom(12)
    cipher = AES.new(PROTECTION_KEY, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(data)
    return nonce + tag + ct

def unprotect_secret(blob: bytes) -> bytes:
    nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
    cipher = AES.new(PROTECTION_KEY, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)

def ensure_user_keypair(user):
    if not user.sharing_public_key or not user.sharing_private_key_enc:
        key = RSA.generate(2048)
        user.sharing_public_key = key.public_key().export_key().decode()
        user.sharing_private_key_enc = protect_secret(key.export_key()).hex()
    return user.sharing_public_key

def get_user_private_key(user):
    raw = unprotect_secret(bytes.fromhex(user.sharing_private_key_enc))
    return RSA.import_key(raw)

def encrypt_share_file(data: bytes, share_key: bytes):
    cipher = AES.new(share_key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce, tag, ct

def decrypt_share_file(nonce: bytes, tag: bytes, ciphertext: bytes, share_key: bytes):
    cipher = AES.new(share_key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def wrap_share_key(share_key: bytes, public_key_pem: str) -> bytes:
    rsa_key = RSA.import_key(public_key_pem)
    return PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256).encrypt(share_key)

def unwrap_share_key(wrapped: bytes, user):
    private_key = get_user_private_key(user)
    return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(wrapped)
