"""Validasi PIHAK KETIGA (pyHanko) — alat uji independen, BUKAN bagian aplikasi.
Pakai:  python tests/validate_thirdparty.py [file.pdf] [root.pem]
"""
import sys, os
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko.keys import load_cert_from_pemder

here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
pdf = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "signed.pdf")
root = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, "root.pem")

vc = ValidationContext(trust_roots=[load_cert_from_pemder(root)], allow_fetching=False)
with open(pdf, "rb") as f:
    r = PdfFileReader(f)
    sigs = r.embedded_regular_signatures
    print("jumlah tanda tangan:", len(sigs))
    for s in sigs:
        st = validate_pdf_signature(s, vc)
        print(st.pretty_print_details())
        print("intact:", st.intact, "| valid:", st.valid, "| trusted:", st.trusted, "| bottom_line:", st.bottom_line)
