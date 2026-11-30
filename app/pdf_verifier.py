"""
Verifikasi tanda tangan PDF (buatan sendiri) — Tugas 3.

Tanpa library verifikasi tanda tangan: kita sendiri yang
 - membaca /ByteRange & /Contents dari byte mentah PDF,
 - menghitung ulang SHA-256 dan membandingkan dengan messageDigest,
 - memverifikasi RSA PKCS#1 v1.5 atas signedAttrs,
 - memverifikasi sertifikat penanda tangan terhadap SIGAP-PDP Root CA,
 - memastikan tanda tangan mencakup SELURUH file (menolak konten tambahan setelahnya).
asn1crypto hanya dipakai sebagai parser DER; RSA verify memakai primitive PyCryptodome.
"""
import re
import hashlib
import datetime
from dataclasses import dataclass, field, asdict

from asn1crypto import cms, x509 as ax509
from Cryptodome.Hash import SHA256
from Cryptodome.PublicKey import RSA
from Cryptodome.Signature import pkcs1_15

# status akhir
VALID = "VALID"
MODIFIED = "MODIFIED"
UNTRUSTED = "UNTRUSTED"
NO_SIGNATURE = "NO_SIGNATURE"
INVALID = "INVALID"

STATUS_TEXT = {
    VALID: "Tanda tangan sah — dokumen asli dan belum diubah.",
    MODIFIED: "DOKUMEN TELAH DIUBAH setelah ditandatangani.",
    UNTRUSTED: "Penanda tangan tidak dipercaya (sertifikat bukan dari SIGAP-PDP Root CA).",
    NO_SIGNATURE: "Dokumen tidak memiliki tanda tangan digital.",
    INVALID: "Tanda tangan tidak valid / rusak.",
}


@dataclass
class VerifyResult:
    status: str = NO_SIGNATURE
    checks: list = field(default_factory=list)   # [(nama, lulus?, keterangan)]
    signer: str = ""
    signer_serial: str = ""
    signing_time: str = ""
    cert_sha256: str = ""
    doc_sha256: str = ""
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == VALID

    @property
    def message(self) -> str:
        return STATUS_TEXT[self.status]

    def add(self, name, passed, detail=""):
        self.checks.append({"name": name, "passed": bool(passed), "detail": detail})
        return passed

    def as_dict(self):
        d = asdict(self)
        d["ok"], d["message"] = self.ok, self.message
        return d


def _find_byterange(pdf: bytes):
    matches = list(re.finditer(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf))
    return matches


def _name_attr(name: ax509.Name, key: str) -> str:
    try:
        return name.native.get(key, "") or ""
    except Exception:
        return ""


def verify_pdf(pdf: bytes, root_ca_pem_der: bytes, expected_cert_sha256: str | None = None) -> VerifyResult:
    """root_ca_pem_der = sertifikat Root CA tepercaya (DER)."""
    res = VerifyResult()
    res.doc_sha256 = hashlib.sha256(pdf).hexdigest()

    matches = _find_byterange(pdf)
    if not matches:
        res.status = NO_SIGNATURE
        res.add("Tanda tangan ditemukan", False, "Tidak ada /ByteRange pada dokumen")
        return res
    res.add("Tanda tangan ditemukan", True, f"{len(matches)} tanda tangan")

    m = matches[-1]
    br = [int(m.group(i)) for i in range(1, 5)]
    a, b, c, d = br
    total = len(pdf)

    # 1. Struktur & cakupan ByteRange
    structure_ok = a == 0 and 0 < b < c and c + d <= total
    if not res.add("Struktur ByteRange valid", structure_ok, str(br)):
        res.status = INVALID
        return res
    covers_all = (c + d == total)
    gap = pdf[b:c]
    if not res.add("Cakupan hingga akhir file", covers_all,
                   "Seluruh byte kecuali /Contents" if covers_all else
                   f"{total - (c + d)} byte tambahan setelah area bertanda tangan"):
        res.status = MODIFIED
        return res
    if not (gap.startswith(b"<") and gap.endswith(b">")):
        res.add("Format /Contents", False, "bukan hex string")
        res.status = INVALID
        return res

    # 2. Parse CMS
    try:
        der = bytes.fromhex(gap[1:-1].decode("ascii"))
        info = cms.ContentInfo.load(der)
        sd = info["content"]
        si = sd["signer_infos"][0]
        res.add("Struktur CMS/PKCS#7 terbaca", True)
    except Exception as e:
        res.add("Struktur CMS/PKCS#7 terbaca", False, str(e))
        res.status = INVALID
        return res

    # 3. Digest dokumen
    if si["digest_algorithm"]["algorithm"].native != "sha256":
        res.add("Algoritma hash SHA-256", False, si["digest_algorithm"]["algorithm"].native)
        res.status = INVALID
        return res
    attrs = {a_["type"].native: a_["values"][0] for a_ in si["signed_attrs"]}
    signed_bytes = pdf[a:b] + pdf[c:c + d]
    computed = hashlib.sha256(signed_bytes).digest()
    claimed = attrs["message_digest"].native
    digest_ok = computed == claimed
    res.add("Hash dokumen cocok (integritas)", digest_ok,
            "SHA-256 byte-range = messageDigest" if digest_ok else "Isi dokumen berbeda dari saat ditandatangani")

    # 4. Cari sertifikat penanda tangan
    sid = si["sid"].chosen
    signer_cert = None
    for ch in sd["certificates"]:
        cert = ch.chosen
        if cert.serial_number == sid["serial_number"].native and cert.issuer == sid["issuer"]:
            signer_cert = cert
    if signer_cert is None:
        res.add("Sertifikat penanda tangan ada", False)
        res.status = INVALID
        return res
    res.signer = _name_attr(signer_cert.subject, "common_name")
    res.signer_serial = _name_attr(signer_cert.subject, "serial_number")
    res.cert_sha256 = hashlib.sha256(signer_cert.dump()).hexdigest()
    st = attrs.get("signing_time")
    signing_dt = st.native if st is not None else None
    res.signing_time = signing_dt.strftime("%d-%m-%Y %H:%M:%S UTC") if signing_dt else ""

    # 5. Verifikasi RSA atas signedAttrs
    try:
        raw = si["signed_attrs"].dump()
        to_verify = b"\x31" + raw[1:]
        pub = RSA.import_key(signer_cert.public_key.dump())
        pkcs1_15.new(pub).verify(SHA256.new(to_verify), si["signature"].native)
        sig_ok = True
    except Exception:
        sig_ok = False
    res.add("Tanda tangan RSA sah (otentikasi)", sig_ok,
            "Ditandatangani dengan kunci privat pemilik sertifikat" if sig_ok else "Signature tidak cocok dengan sertifikat")

    # 6. Rantai kepercayaan ke Root CA
    root = ax509.Certificate.load(root_ca_pem_der)
    chain_ok, detail = _verify_chain(signer_cert, root, signing_dt)
    res.add("Sertifikat diterbitkan SIGAP-PDP Root CA", chain_ok, detail)

    # 7. Pin sertifikat (opsional): harus sama dengan sertifikat terdaftar di DB
    pin_ok = True
    if expected_cert_sha256:
        pin_ok = res.cert_sha256 == expected_cert_sha256
        res.add("Sertifikat sama dengan yang terdaftar", pin_ok)

    if not digest_ok:
        res.status = MODIFIED
    elif not sig_ok:
        res.status = INVALID
    elif not chain_ok or not pin_ok:
        res.status = UNTRUSTED
    else:
        res.status = VALID
    return res


def _verify_chain(cert: ax509.Certificate, root: ax509.Certificate, when) -> tuple[bool, str]:
    try:
        if cert.issuer != root.subject:
            return False, "Issuer tidak sama dengan Root CA"
        # tanda tangan CA atas sertifikat
        if cert["signature_algorithm"]["algorithm"].native != "sha256_rsa":
            return False, "Algoritma sertifikat tidak didukung"
        ca_pub = RSA.import_key(root.public_key.dump())
        pkcs1_15.new(ca_pub).verify(SHA256.new(cert["tbs_certificate"].dump()), cert["signature_value"].native)
        # masa berlaku (dibandingkan dengan waktu tanda tangan yang diklaim)
        ref = when or datetime.datetime.now(datetime.timezone.utc)
        nb, na = cert["tbs_certificate"]["validity"]["not_before"].native, cert["tbs_certificate"]["validity"]["not_after"].native
        if not (nb <= ref <= na):
            return False, "Sertifikat di luar masa berlaku"
        # key usage: harus boleh menandatangani dokumen
        ku = cert.key_usage_value.native if cert.key_usage_value is not None else set()
        if not ({"digital_signature", "non_repudiation"} & set(ku)):
            return False, "KeyUsage tidak mengizinkan penandatanganan"
        if cert.ca:
            return False, "Sertifikat CA tidak boleh dipakai menandatangani dokumen"
        return True, "Rantai sertifikat valid"
    except Exception as e:
        return False, f"Verifikasi sertifikat gagal: {type(e).__name__}"
