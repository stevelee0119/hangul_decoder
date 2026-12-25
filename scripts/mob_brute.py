import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, hashlib, zlib
import hwp_recover as H
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

PW='89612!'
o2=olefile.OleFileIO('rev/mob/memo2.hwp')
S=o2.openstream('BodyText/Section0').read()
def inflate_ok(dec):
    for wbits in (-15,15,31):
        try:
            inf=zlib.decompressobj(wbits).decompress(dec)
            if len(inf)>=64: return (wbits,len(inf),inf[:12].hex())
        except Exception: pass
    return None

pwb={'l':PW.encode('latin-1'),'u':PW.encode('utf-16-le')}
offsets=[0,4,8,12,16]
hits=[]
def kdfs(salt):
    out={}
    for en,pb in pwb.items():
        out[f'sha1({en}+s)']=hashlib.sha1(pb+salt).digest()
        out[f'sha1(s+{en})']=hashlib.sha1(salt+pb).digest()
        out[f'sha256({en}+s)']=hashlib.sha256(pb+salt).digest()
        out[f'sha256(s+{en})']=hashlib.sha256(salt+pb).digest()
        for it in (1,1000,1024,2048,4096):
            try: out[f'pbk1-{en}-i{it}']=PBKDF2HMAC(algorithm=hashes.SHA1(),length=32,salt=salt,iterations=it).derive(pb)
            except Exception: pass
            try: out[f'pbk256-{en}-i{it}']=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=it).derive(pb)
            except Exception: pass
    return out

def decs(key,data,iv):
    r=[]
    for klen in (16,32):
        if len(key)<klen: continue
        kk=key[:klen]
        try: r.append(('jcfb',H._hwp_cfb_decrypt(kk,data))) if klen==16 else None
        except Exception: pass
        d16=data[:len(data)//16*16]
        for mdn,mk in [('cbc',modes.CBC(iv)),('cfb',modes.CFB(iv)),('ctr',modes.CTR(iv)),('ecb',modes.ECB()),('ofb',modes.OFB(iv))]:
            try:
                de=Cipher(algorithms.AES(kk),mk,backend=default_backend()).decryptor()
                r.append((f'{mdn}k{klen}',de.update(d16)))
            except Exception: pass
    return r

tested=0
for off in offsets:
    data=S[off:]
    header=S[:off]
    saltcands={'empty':b'','hdr':header,'trailX':S[-16:-8],'trailY':S[-4:],'trail16':S[-16:],'magic':bytes.fromhex('38a4ce59')}
    ivcands={'iv0':b'\0'*16}
    if off>=16: ivcands['ivhdr']=header[:16]
    if off==8: ivcands['ivhdr8x2']=(header+header)[:16]
    for sn,salt in saltcands.items():
        for kn,key in kdfs(salt).items():
            for ivn,iv in ivcands.items():
                for mdn,dec in decs(key,data,iv):
                    tested+=1
                    r=inflate_ok(dec)
                    if r: hits.append((off,sn,kn,ivn,mdn,r))
print("tested combos:",tested)
print("HITS:",len(hits))
for h in hits[:20]: print("  ",h)
o2.close()
