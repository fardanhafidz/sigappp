from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    nik = Column(String(18), unique=True, index=True, nullable=False)
    nama = Column(String(100), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    kdf_salt = Column(String(64), nullable=False)  # Hex salt acak untuk PBKDF2
    role = Column(String(20), default="kpm", nullable=False)  # "kpm" atau "verifikator"
    sharing_public_key = Column(Text, nullable=True)
    sharing_private_key_enc = Column(Text, nullable=True)  # RSA private key protected by AES-GCM
    sign_cert_pem = Column(Text, nullable=True)           # Sertifikat X.509 penanda tangan (publik)
    sign_private_key_enc = Column(Text, nullable=True)    # Kunci privat RSA, dienkripsi dgn kunci turunan password
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relasi
    applications = relationship("Application", back_populates="user", cascade="all, delete-orphan")
    documents = relationship("Document", back_populates="user", cascade="all, delete-orphan")
    share_requests_sent = relationship("ShareRequest", foreign_keys="ShareRequest.requester_id", cascade="all, delete-orphan")
    share_requests_received = relationship("ShareRequest", foreign_keys="ShareRequest.owner_id", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<User nik={self.nik} role={self.role}>"


class Application(Base):
    __tablename__ = "applications"

    id = Column(Integer, primary_key=True, index=True)
    nomor_pengajuan = Column(String(50), unique=True, index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    keterangan = Column(Text, nullable=True)  # Disimpan terenkripsi AES-256-CBC (format ENC:AES256CBC:<iv>:<ct>)
    status = Column(String(20), default="Pending", nullable=False)  # Pending, Approved, Rejected
    verifikator_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    # Relasi
    user = relationship("User", back_populates="applications")
    documents = relationship("Document", back_populates="application", cascade="all, delete-orphan", order_by="Document.id")

    def __repr__(self):
        return f"<Application {self.nomor_pengajuan} status={self.status}>"


class Document(Base):
    __tablename__ = "documents"

    id = Column(Integer, primary_key=True, index=True)
    file_id = Column(String(64), unique=True, index=True, nullable=False)  # UUID penyimpanan
    application_id = Column(Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    category = Column(String(50), nullable=False)  # ktp_kk, slip_gaji, berita_acara, video_rumah
    category_label = Column(String(100), nullable=False)
    original_filename = Column(String(255), nullable=False)
    mime_type = Column(String(100), nullable=False)
    cipher_used = Column(String(50), nullable=False)  # AES-256-CBC, DES-CBC, RC4
    iv_hex = Column(String(64), nullable=True)  # IV hex (AES/DES CBC) atau nonce hex 16-byte (RC4)
    sha256_hash = Column(String(64), nullable=True)  # Hash SHA-256 file asli untuk verifikasi keutuhan
    signature_code = Column(String(32), unique=True, index=True, nullable=True)  # Kode verifikasi publik (QR)
    signed_at = Column(DateTime, nullable=True)  # Waktu ditandatangani (UTC)
    file_size = Column(Integer, nullable=False)  # Ukuran dalam bytes
    file_path = Column(String(255), nullable=False)  # Path file .enc pada disk
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relasi
    application = relationship("Application", back_populates="documents")
    user = relationship("User", back_populates="documents")

    def __repr__(self):
        return f"<Document {self.original_filename} ({self.cipher_used})>"


class ShareRequest(Base):
    __tablename__ = "share_requests"
    id = Column(Integer, primary_key=True, index=True)
    requester_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    document_ids = Column(Text, nullable=False)  # JSON array of document ids
    status = Column(String(20), default="Pending", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    requester = relationship("User", foreign_keys=[requester_id])
    owner = relationship("User", foreign_keys=[owner_id])
    shared_items = relationship("SharedItem", back_populates="share_request", cascade="all, delete-orphan")


class SharedItem(Base):
    __tablename__ = "shared_items"
    id = Column(Integer, primary_key=True, index=True)
    share_request_id = Column(Integer, ForeignKey("share_requests.id", ondelete="CASCADE"), nullable=False)
    document_id = Column(Integer, ForeignKey("documents.id", ondelete="CASCADE"), nullable=False)
    file_path = Column(String(255), nullable=False)
    original_filename = Column(String(255), nullable=False)
    mime_type = Column(String(100), nullable=False)
    nonce_hex = Column(String(64), nullable=False)
    wrapped_key_hex = Column(Text, nullable=False)  # RSA-OAEP encrypted for recipient
    protected_key_hex = Column(Text, nullable=False)  # protected server-side AES-GCM copy
    tag_hex = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    share_request = relationship("ShareRequest", back_populates="shared_items")
    document = relationship("Document")
