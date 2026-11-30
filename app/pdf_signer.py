"""
Penandatanganan PDF (buatan sendiri) â€” Tugas 3.

Format: PDF signature standar  /Filter /Adobe.PPKLite  /SubFilter /adbe.pkcs7.detached
agar dapat diverifikasi pembaca PDF pihak ketiga (Adobe, Foxit, Okular, pyHanko).

Langkah (semuanya logika sendiri; library hanya untuk struktur PDF, DER, RSA primitive):
 1. Tempel field tanda tangan + stempel visual (teks + QR) -> tulis PDF dgn placeholder /Contents.
 2. Isi /ByteRange = seluruh file KECUALI nilai /Contents.
 3. Hash SHA-256 atas byte-range tsb  -> atribut CMS `messageDigest`.
 4. Tanda tangan RSA PKCS#1 v1.5 atas DER(signedAttrs) dengan kunci privat pemilik.
 5. Tanam CMS SignedData (DER, hex) ke dalam /Contents.
"""
import io
import re
import hashlib
import datetime

import qrcode
from asn1crypto import cms, x509 as ax509
from Cryptodome.Hash import SHA256
from Cryptodome.Signature import pkcs1_15
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import serialization
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject, ByteStringObject, DecodedStreamObject, DictionaryObject, FloatObject,
    NameObject, NumberObject, TextStringObject,
)

SIG_PLACEHOLDER_BYTES = 8192            # ruang untuk CMS (cert user + root + signature)
_BR_PLACEHOLDER = 1_000_000_000         # lebar tetap, di-patch setelah ukuran file diketahui


class SigningError(Exception):
    pass


class HexStringObject(ByteStringObject):
    """String PDF berformat hex <...> (wajib untuk /Contents tanda tangan)."""
    def write_to_stream(self, stream) -> None:
        stream.write(b"<" + bytes(self).hex().encode() + b">")


def _pem_to_der(pem: str | bytes) -> bytes:
    if isinstance(pem, str):
        pem = pem.encode()
    return cx509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)


def _latin(s: str) -> str:
    return s.encode("latin-1", "replace").decode("latin-1")


def _pdf_escape(s: str) -> str:
    return _latin(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_stamp(writer, signer_name, signed_at, code, verify_url, w=250, h=78):
    """Appearance stream: kotak + QR (vektor) + teks."""
    qr = qrcode.QRCode(border=0, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(verify_url)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    n = len(matrix)
    size = h - 12
    cell = size / n

    ops = ["q", "1 1 1 rg", f"0 0 {w} {h} re f", "0.1 0.4 0.3 RG 1.2 w", f"0.6 0.6 {w-1.2} {h-1.2} re S", "0 g"]
    for r, row in enumerate(matrix):
        for c, on in enumerate(row):
            if on:
                x = 6 + c * cell
                y = h - 6 - (r + 1) * cell
                ops.append(f"{x:.2f} {y:.2f} {cell+0.02:.2f} {cell+0.02:.2f} re f")
    tx = 6 + size + 8
    lines = [
        ("F2", 8.5, h - 16, "DITANDATANGANI SECARA DIGITAL"),
        ("F1", 8, h - 30, signer_name[:34]),
        ("F1", 7, h - 42, "Waktu : " + signed_at.strftime("%d-%m-%Y %H:%M:%S UTC")),
        ("F1", 7, h - 53, "Kode  : " + code),
        ("F1", 6.5, h - 67, "Pindai QR untuk verifikasi keaslian"),
    ]
    ops.append("BT")
    for font, sz, y, text in lines:
        ops.append(f"/{font} {sz} Tf 1 0 0 1 {tx:.1f} {y:.1f} Tm ({_pdf_escape(text)}) Tj")
    ops.append("ET Q")

    stream = DecodedStreamObject()
    stream.set_data("\n".join(ops).encode("latin-1"))
    font1 = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                              NameObject("/BaseFont"): NameObject("/Helvetica"), NameObject("/Encoding"): NameObject("/WinAnsiEncoding")})
    font2 = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                              NameObject("/BaseFont"): NameObject("/Helvetica-Bold"), NameObject("/Encoding"): NameObject("/WinAnsiEncoding")})
    stream.update({
        NameObject("/Type"): NameObject("/XObject"),
        NameObject("/Subtype"): NameObject("/Form"),
        NameObject("/BBox"): ArrayObject([FloatObject(0), FloatObject(0), FloatObject(w), FloatObject(h)]),
        NameObject("/Resources"): DictionaryObject({
            NameObject("/Font"): DictionaryObject({NameObject("/F1"): font1, NameObject("/F2"): font2})}),
    })
    return writer._add_object(stream), w, h


def _pdf_date(dt: datetime.datetime) -> str:
    return "D:" + dt.strftime("%Y%m%d%H%M%S") + "Z"


def _build_cms(signed_bytes: bytes, rsa_key, user_cert_pem: str, ca_cert_pem: bytes, signing_time) -> bytes:
    user_cert = ax509.Certificate.load(_pem_to_der(user_cert_pem))
    ca_cert = ax509.Certificate.load(_pem_to_der(ca_cert_pem))

    digest = hashlib.sha256(signed_bytes).digest()
    attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": signing_time})]}),
        cms.CMSAttribute({"type": "message_digest", "values": [digest]}),
    ])
    sid = cms.SignerIdentifier({"issuer_and_serial_number": cms.IssuerAndSerialNumber({
        "issuer": user_cert.issuer, "serial_number": user_cert.serial_number})})
    signer_info = cms.SignerInfo({
        "version": "v1", "sid": sid,
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": attrs,
        "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
        "signature": b"",
    })
    # Yang ditandatangani = DER(signedAttrs) dgn tag SET (0x31), bukan tag [0] implisit.
    raw_attrs = signer_info["signed_attrs"].dump()
    to_sign = b"\x31" + raw_attrs[1:]
    signature = pkcs1_15.new(rsa_key).sign(SHA256.new(to_sign))
    signer_info["signature"] = signature

    signed_data = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "data"},
        "certificates": [cms.CertificateChoices(name="certificate", value=user_cert),
                         cms.CertificateChoices(name="certificate", value=ca_cert)],
        "signer_infos": [signer_info],
    })
    return cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()


def sign_pdf(pdf_bytes: bytes, rsa_key, user_cert_pem: str, ca_cert_pem: bytes,
             signer_name: str, code: str, verify_url: str,
             reason: str = "Pernyataan keaslian dokumen persyaratan bansos",
             location: str = "SIGAP-PDP Dinsos") -> bytes:
    if b"/ByteRange" in pdf_bytes:
        raise SigningError("PDF ini sudah memiliki tanda tangan digital.")
    if not pdf_bytes.startswith(b"%PDF"):
        raise SigningError("Berkas bukan PDF yang valid.")
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        if reader.is_encrypted:
            raise SigningError("PDF terproteksi password tidak dapat ditandatangani.")
        writer = PdfWriter(clone_from=reader)
    except SigningError:
        raise
    except Exception as e:
        raise SigningError(f"PDF tidak dapat dibaca: {e}")

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    page = writer.pages[-1]
    stamp_ref, w, h = _build_stamp(writer, signer_name, now, code, verify_url)
    mb = page.mediabox
    x0, y0 = float(mb.left) + 36, float(mb.bottom) + 36
    rect = ArrayObject([FloatObject(x0), FloatObject(y0), FloatObject(x0 + w), FloatObject(y0 + h)])

    sig = DictionaryObject({
        NameObject("/Type"): NameObject("/Sig"),
        NameObject("/Filter"): NameObject("/Adobe.PPKLite"),
        NameObject("/SubFilter"): NameObject("/adbe.pkcs7.detached"),
        NameObject("/ByteRange"): ArrayObject([NumberObject(0)] + [NumberObject(_BR_PLACEHOLDER)] * 3),
        NameObject("/Contents"): HexStringObject(b"\x00" * SIG_PLACEHOLDER_BYTES),
        NameObject("/M"): TextStringObject(_pdf_date(now)),
        NameObject("/Name"): TextStringObject(_latin(signer_name)),
        NameObject("/Reason"): TextStringObject(reason),
        NameObject("/Location"): TextStringObject(location),
    })
    sig_ref = writer._add_object(sig)
    widget = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/Widget"),
        NameObject("/FT"): NameObject("/Sig"),
        NameObject("/T"): TextStringObject("SIGAPSignature1"),
        NameObject("/V"): sig_ref,
        NameObject("/F"): NumberObject(132),
        NameObject("/Rect"): rect,
        NameObject("/P"): page.indirect_reference,
        NameObject("/AP"): DictionaryObject({NameObject("/N"): stamp_ref}),
    })
    widget_ref = writer._add_object(widget)
    if "/Annots" in page:
        page["/Annots"].get_object().append(widget_ref)
    else:
        page[NameObject("/Annots")] = ArrayObject([widget_ref])

    root = writer._root_object
    if "/AcroForm" in root:
        acro = root["/AcroForm"].get_object()
        if "/Fields" not in acro:
            acro[NameObject("/Fields")] = ArrayObject()
        acro["/Fields"].get_object().append(widget_ref)
    else:
        acro = DictionaryObject({NameObject("/Fields"): ArrayObject([widget_ref])})
        root[NameObject("/AcroForm")] = acro
    acro[NameObject("/SigFlags")] = NumberObject(3)

    buf = io.BytesIO()
    writer.write(buf)
    data = bytearray(buf.getvalue())

    m_c = re.search(rb"/Contents\s*<(0+)>", data)
    m_b = re.search(rb"/ByteRange\s*\[([^\]]*)\]", data)
    if not m_c or not m_b or len(m_c.group(1)) != SIG_PLACEHOLDER_BYTES * 2:
        raise SigningError("Gagal menyiapkan placeholder tanda tangan.")
    hex_start = m_c.start(1) - 1          # posisi '<'
    hex_end = m_c.end(1) + 1              # setelah '>'
    byte_range = [0, hex_start, hex_end, len(data) - hex_end]

    br_text = " ".join(str(x) for x in byte_range).ljust(len(m_b.group(1)))
    if len(br_text) != len(m_b.group(1)):
        raise SigningError("ByteRange melebihi ruang placeholder.")
    data[m_b.start(1):m_b.end(1)] = br_text.encode()

    signed_bytes = bytes(data[:hex_start]) + bytes(data[hex_end:])
    der = _build_cms(signed_bytes, rsa_key, user_cert_pem, ca_cert_pem, now)
    if len(der) > SIG_PLACEHOLDER_BYTES:
        raise SigningError("Struktur tanda tangan lebih besar dari placeholder.")
    data[hex_start + 1:hex_end - 1] = der.hex().upper().ljust(SIG_PLACEHOLDER_BYTES * 2, "0").encode()
    return bytes(data)
