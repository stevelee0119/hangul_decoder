import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, hashlib, zlib
import hwp_recover as H
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

PW='89612!'
o1=olefile.OleFileIO('rev/mob/memo1.hwp'); o2=olefile.OleFileIO('rev/mob/memo2.hwp')
Pu=zlib.decompressobj(-15).decompress(o1.openstream('BodyText/Section0').read())  # uncompressed GT
C=o2.openstream('BodyText/Section0').read()
GThead=Pu[:16]
print("GT uncompressed BodyText head:",GThead.hex()," len=",len(Pu))

def inflate_ok(dec):
    try:
        inf=zlib.decompressobj(-15).decompress(dec)
    except Exception:
        return None
    return inf if len(inf)>=4 else None

def oracle(dec):
    inf=inflate_ok(dec)
    if inf is None: return 0
    # score by matching GT head
    n=min(len(inf),len(GThead)); i=0
    while i<n and inf[i]==GThead[i]: i+=1
    return 100000+i if i>=4 else (1+len(inf))  # inflate-any gets small score

encs={'latin1':PW.encode('latin-1'),'utf16le':PW.encode('utf-16-le'),
      'utf16be':PW.encode('utf-16-be'),'utf8':PW.encode('utf-8'),'cp949':PW.encode('cp949')}
def interleave(pb,seed=0xEC):
    buf=bytearray(160)
    for i in range(len(pb)):
        if i*2+1>=160: break
        prev=pb[i-1] if i else seed
        buf[i*2]=((2*prev)|(prev>>7))&0xff; buf[i*2+1]=pb[i]
    return bytes(b for b in buf if b!=0)

keys={}
for en,pb in encs.items():
    keys[f'sha1-il:{en}']=hashlib.sha1(interleave(pb)).digest()
    keys[f'sha1:{en}']=hashlib.sha1(pb).digest()
    keys[f'sha256:{en}']=hashlib.sha256(pb).digest()
    keys[f'md5:{en}']=hashlib.md5(pb).digest()
    # PBKDF2 empty salt, few iter counts
    for it in (1,1024,4096):
        try:
            k=PBKDF2HMAC(algorithm=hashes.SHA1(),length=32,salt=b'',iterations=it).derive(pb)
            keys[f'pbkdf2sha1-i{it}:{en}']=k
        except Exception: pass

def run(name,k):
    res=[]
    for klen in (16,24,32):
        if len(k)<klen: continue
        kk=k[:klen]
        try:
            d=H._hwp_cfb_decrypt(kk,C); res.append((oracle(d),f'{name}|k{klen}|jcfb'))
        except Exception: pass
        pl16=C[:len(C)//16*16]
        for mdn,mk in [('ecb',modes.ECB()),('cbc',modes.CBC(b'\0'*16)),
                       ('cfb',modes.CFB(b'\0'*16)),('ofb',modes.OFB(b'\0'*16)),('ctr',modes.CTR(b'\0'*16))]:
            try:
                de=Cipher(algorithms.AES(kk),mk,backend=default_backend()).decryptor()
                res.append((oracle(de.update(pl16)),f'{name}|k{klen}|{mdn}'))
            except Exception: pass
    return res

allr=[]
for n,k in keys.items(): allr+=run(n,k)
allr.sort(reverse=True)
print("\nTOP (score; >=100000 means valid inflate matching GT head):")
for s,name in allr[:12]:
    print("  %7d  %s"%(s,name))
o1.close(); o2.close()
