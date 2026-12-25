import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, hashlib, zlib
from cryptography.hazmat.decrepit.ciphers.algorithms import SEED
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.backends import default_backend

PW='89612!'
o2=olefile.OleFileIO('rev/mob/memo2.hwp')
S=o2.openstream('BodyText/Section0').read()
payload=S[:-16]                      # trailer 16
payload=payload[:len(payload)//16*16]
GThead=bytes.fromhex('42008001')

def ok(dec):
    try: inf=zlib.decompressobj(-15).decompress(dec)
    except Exception: return None
    if len(inf)>=1000 and inf[:4]==GThead: return ('REAL',len(inf))
    if len(inf)>=300: return ('long',len(inf),inf[:6].hex())
    return None

def seed_dec(key,data,mode,iv=b'\0'*16):
    m={'ecb':modes.ECB(),'cbc':modes.CBC(iv),'cfb':modes.CFB(iv),'ofb':modes.OFB(iv)}[mode]
    d=Cipher(SEED(key),m,backend=default_backend()).decryptor()
    return d.update(data)+d.finalize()

encs={'utf16le':PW.encode('utf-16-le'),'ascii':PW.encode('ascii'),'utf8':PW.encode('utf-8'),
      'utf16le+nul':PW.encode('utf-16-le')+b'\0\0'}
hits=[]
for en,pb in encs.items():
    dg=hashlib.sha1(pb).digest()
    hx_u=dg.hex().upper(); hx_l=dg.hex()
    keycands={
      'hexUP[:16]ascii':hx_u[:16].encode('ascii'),
      'hexLO[:16]ascii':hx_l[:16].encode('ascii'),
      'hexUP utf16le[:16]':hx_u.encode('utf-16-le')[:16],
      'hexLO utf16le[:16]':hx_l.encode('utf-16-le')[:16],
      'rawdigest[:16]':dg[:16],
    }
    for kn,key in keycands.items():
        if len(key)!=16: continue
        for mode in ('ecb','cbc','cfb','ofb'):
            r=ok(seed_dec(key,payload,mode))
            if r: hits.append((en,kn,mode,r))
print("HITS:",len(hits))
for h in hits: print("  ",h)
o2.close()
