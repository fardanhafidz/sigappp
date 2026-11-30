import os, json, uuid, base64, io
from fastapi import APIRouter, Request, Depends, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session, joinedload
from app.database import get_db, BASE_DIR
from app.models import User, Application, Document, ShareRequest, SharedItem
from app.auth import get_current_user
from app.crypto_engine import get_user_cipher_key, decrypt_aes_256_cbc, decrypt_des_cbc, decrypt_rc4
from app.sharing_crypto import ensure_user_keypair, wrap_share_key, protect_secret, unprotect_secret, encrypt_share_file, decrypt_share_file, unwrap_share_key
from Cryptodome.Random import get_random_bytes
from Cryptodome.Protocol.KDF import PBKDF2
from Cryptodome.Hash import SHA256
from Cryptodome.Cipher import AES
from fastapi.responses import Response

router = APIRouter(prefix="/sharing", tags=["Data Sharing"])
templates = Jinja2Templates(directory="app/templates")
templates.env.filters["from_json"] = json.loads
SHARE_DIR = os.path.join(BASE_DIR, "storage", "sharing")
os.makedirs(SHARE_DIR, exist_ok=True)

def current_kpm(request, db):
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(303, headers={"Location":"/auth/login?msg=Silakan+masuk"})
    if user.role != "kpm":
        raise HTTPException(303, headers={"Location":"/verifier/dashboard?error=Akses+khusus+KPM"})
    return user

def decrypt_owner_document(doc, owner):
    path = os.path.join(BASE_DIR, doc.file_path)
    if not os.path.isfile(path): raise ValueError("File dokumen asli tidak ditemukan")
    with open(path,"rb") as f: ct=f.read()
    if "AES" in doc.cipher_used:
        key=get_user_cipher_key(owner.nik, owner.kdf_salt,"AES-256-CBC")
        return decrypt_aes_256_cbc(ct,key,bytes.fromhex(doc.iv_hex))
    if "DES" in doc.cipher_used:
        key=get_user_cipher_key(owner.nik, owner.kdf_salt,"DES-CBC")
        return decrypt_des_cbc(ct,key,bytes.fromhex(doc.iv_hex))
    if "RC4" in doc.cipher_used:
        key=get_user_cipher_key(owner.nik, owner.kdf_salt,"RC4")
        return decrypt_rc4(ct,key,bytes.fromhex(doc.iv_hex))
    raise ValueError("Cipher dokumen tidak dikenal")


@router.post("/private-key/export")
async def export_private_key(request: Request, passphrase: str=Form(...), db: Session=Depends(get_db)):
    user=current_kpm(request,db)
    if len(passphrase)<12:
        return RedirectResponse("/sharing/?error=Passphrase+ekspor+minimal+12+karakter",303)
    ensure_user_keypair(user); db.commit()
    raw=unprotect_secret(bytes.fromhex(user.sharing_private_key_enc))
    salt=get_random_bytes(16); nonce=get_random_bytes(12)
    key=PBKDF2(passphrase,salt,dkLen=32,count=300000,hmac_hash_module=SHA256)
    cipher=AES.new(key,AES.MODE_GCM,nonce=nonce)
    ct,tag=cipher.encrypt_and_digest(raw)
    package=json.dumps({"format":"SIGAP-PDP-PRIVATE-KEY-1","kdf":"PBKDF2-HMAC-SHA256","iterations":300000,"salt_hex":salt.hex(),"nonce_hex":nonce.hex(),"tag_hex":tag.hex(),"private_key_ciphertext_hex":ct.hex()},indent=2)
    return Response(package,media_type="application/json",headers={"Content-Disposition":"attachment; filename=sigapp-private-key-encrypted.json"})

@router.get("/", response_class=HTMLResponse)
async def sharing_home(request: Request, db: Session=Depends(get_db)):
    user=current_kpm(request,db)
    ensure_user_keypair(user); db.commit()
    incoming=(db.query(ShareRequest).options(joinedload(ShareRequest.requester),joinedload(ShareRequest.shared_items))
              .filter(ShareRequest.owner_id==user.id).order_by(ShareRequest.created_at.desc()).all())
    outgoing=(db.query(ShareRequest).options(joinedload(ShareRequest.owner),joinedload(ShareRequest.shared_items))
              .filter(ShareRequest.requester_id==user.id).order_by(ShareRequest.created_at.desc()).all())
    own_docs=db.query(Document).filter(Document.user_id==user.id).order_by(Document.id).all()
    users=db.query(User).filter(User.role=="kpm",User.id!=user.id).order_by(User.nama).all()
    return templates.TemplateResponse(request=request,name="sharing.html",context={"current_user":user,"incoming":incoming,"outgoing":outgoing,"own_docs":own_docs,"users":users})

@router.post("/request")
async def make_request(request: Request, owner_nik: str=Form(...), categories: list[str]=Form(...), db: Session=Depends(get_db)):
    user=current_kpm(request,db)
    owner=db.query(User).filter(User.nik==owner_nik,User.role=="kpm").first()
    if not owner or owner.id==user.id: return RedirectResponse("/sharing/?error=Pemilik+data+tidak+valid",303)
    docs=db.query(Document).filter(Document.user_id==owner.id,Document.category.in_(categories)).all()
    if not docs or len(docs)!=len(set(categories)): return RedirectResponse("/sharing/?error=Dokumen+terpilih+tidak+tersedia+atau+tidak+valid",303)
    # Prevent duplicate pending requests with identical target/document selection.
    ensure_user_keypair(user)
    ids_json=json.dumps([d.id for d in docs])
    existing=db.query(ShareRequest).filter(ShareRequest.requester_id==user.id,ShareRequest.owner_id==owner.id,ShareRequest.document_ids==ids_json,ShareRequest.status=="Pending").first()
    if existing: return RedirectResponse("/sharing/?error=Permintaan+serupa+masih+pending",303)
    sr=ShareRequest(requester_id=user.id,owner_id=owner.id,document_ids=ids_json,status="Pending")
    db.add(sr); db.commit()
    return RedirectResponse("/sharing/?success=Permintaan+akses+terkirim",303)

@router.post("/request/{request_id}/approve")
async def approve_request(request_id:int,request:Request,db:Session=Depends(get_db)):
    owner=current_kpm(request,db)
    sr=db.query(ShareRequest).filter(ShareRequest.id==request_id,ShareRequest.owner_id==owner.id).first()
    if not sr or sr.status!="Pending": raise HTTPException(404,"Permintaan tidak ditemukan atau sudah diproses")
    requester=db.query(User).filter(User.id==sr.requester_id).first()
    ensure_user_keypair(requester)
    selected=json.loads(sr.document_ids)
    docs=db.query(Document).filter(Document.id.in_(selected),Document.user_id==owner.id).all()
    try:
        for doc in docs:
            plain=decrypt_owner_document(doc,owner)
            share_key=get_random_bytes(32)
            nonce,tag,ciphertext=encrypt_share_file(plain,share_key)
            wrapped=wrap_share_key(share_key,requester.sharing_public_key)
            protected=protect_secret(share_key)
            filename=f"{uuid.uuid4()}.share"
            path=os.path.join(SHARE_DIR,filename)
            with open(path,"wb") as f: f.write(ciphertext)
            item=SharedItem(share_request_id=sr.id,document_id=doc.id,file_path=os.path.join("storage","sharing",filename),original_filename=doc.original_filename,mime_type=doc.mime_type,nonce_hex=nonce.hex(),wrapped_key_hex=wrapped.hex(),protected_key_hex=protected.hex(),tag_hex=tag.hex())
            db.add(item)
        sr.status="Approved"; db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(500,f"Gagal membuat salinan berbagi: {exc}")
    return RedirectResponse("/sharing/?success=Permintaan+disetujui",303)

@router.get("/request/{request_id}/whatsapp-key")
async def owner_whatsapp_key(request_id: int, request: Request, db: Session = Depends(get_db)):
    owner = current_kpm(request, db)

    sr = db.query(ShareRequest).options(
        joinedload(ShareRequest.shared_items)
    ).filter(
        ShareRequest.id == request_id,
        ShareRequest.owner_id == owner.id,
        ShareRequest.status == "Approved"
    ).first()

    if not sr:
        raise HTTPException(404, "Sharing tidak ditemukan")

    items = []

    for item in sr.shared_items:
        key = unprotect_secret(bytes.fromhex(item.protected_key_hex))

        items.append({
            "item_id": item.id,
            "filename": item.original_filename,
            "share_key_hex": key.hex(),
            "cipher": "AES-256-GCM"
        })

    return templates.TemplateResponse(
        request=request,
        name="owner_key.html",
        context={
            "current_user": owner,
            "items": items,
            "sr": sr
        }
    )

@router.get("/decrypt", response_class=HTMLResponse)
async def decrypt_page(request:Request,db:Session=Depends(get_db)):
    user=current_kpm(request,db)
    return templates.TemplateResponse(request=request,name="decrypt.html",context={"current_user":user})

@router.post("/request/{request_id}/reject")
async def reject_request(request_id:int,request:Request,db:Session=Depends(get_db)):
    owner=current_kpm(request,db)
    sr=db.query(ShareRequest).filter(ShareRequest.id==request_id,ShareRequest.owner_id==owner.id,ShareRequest.status=="Pending").first()
    if not sr: raise HTTPException(404,"Permintaan tidak ditemukan")
    sr.status="Rejected"; db.commit()
    return RedirectResponse("/sharing/?success=Permintaan+ditolak",303)

@router.get("/request/{request_id}/payload")
async def key_payload(request_id:int,request:Request,db:Session=Depends(get_db)):
    user=current_kpm(request,db)
    sr=db.query(ShareRequest).options(joinedload(ShareRequest.shared_items)).filter(ShareRequest.id==request_id,ShareRequest.requester_id==user.id,ShareRequest.status=="Approved").first()
    if not sr: raise HTTPException(404,"Sharing tidak ditemukan")
    # A copyable payload for out-of-app WhatsApp/email. Key material is RSA-OAEP wrapped.
    payload={"protocol":"SIGAP-PDP-SHARE-1","recipient_nik":user.nik,"request_id":sr.id,"items":[{"item_id":i.id,"filename":i.original_filename,"wrapped_key_hex":i.wrapped_key_hex} for i in sr.shared_items]}
    return templates.TemplateResponse(request=request,name="payload.html",context={"current_user":user,"payload":json.dumps(payload,indent=2),"sr":sr})

@router.get("/item/{item_id}/download")
async def download_shared(item_id:int,request:Request,db:Session=Depends(get_db)):
    user=current_kpm(request,db)
    item=(db.query(SharedItem).join(ShareRequest).filter(SharedItem.id==item_id,ShareRequest.requester_id==user.id,ShareRequest.status=="Approved").first())
    if not item: raise HTTPException(404,"Data sharing tidak ditemukan atau akses ditolak")
    path=os.path.join(BASE_DIR,item.file_path)
    if not os.path.isfile(path): raise HTTPException(404,"Salinan berkas tidak ditemukan")
    with open(path,"rb") as f: ct=f.read()
    # Do not decrypt on the server for the requester. Deliver an encrypted bundle
    # that can only be opened with the requester's exported private key.
    bundle={
        "format":"SIGAP-PDP-SHARE-BUNDLE-1",
        "item_id":item.id,
        "filename":item.original_filename,
        "mime_type":item.mime_type,
        "nonce_hex":item.nonce_hex,
        "tag_hex":item.tag_hex,
        "ciphertext_base64":base64.b64encode(ct).decode("ascii"),
        "cipher":"AES-256-GCM",
        "key_wrap":"RSA-OAEP-SHA256",
    }
    return Response(json.dumps(bundle,indent=2),media_type="application/json",headers={"Content-Disposition":f'attachment; filename="shared-item-{item.id}.encrypted.json"'})
