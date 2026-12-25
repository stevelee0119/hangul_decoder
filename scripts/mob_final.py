import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, hashlib, zlib
import hwp_recover as H
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

PW='89612!'
o2=olefile.OleFileIO('rev/mob/memo2.hwp')
S=o2.openstream('BodyText/Section0').read()
payload=S[:-16]            # trailer=16 confirmed
def good(dec):
    try:
        inf=zlib.decompressobj(-15).decompress(dec)
    except Exception: return None
    if len(inf)>=1000 and inf[:4]==bytes.fromhex('42008001'): return ('REAL',len(inf))
    if len(inf)>=500: return ('long?',len(inf),inf[:8].hex())
    return None

def il(pb,seed):
    buf=bytearray(160)
    for i in range(len(pb)):
        if i*2+1>=160: break
        prev=pb[i-1] if i else seed
        buf[i*2]=((2*prev)|(prev>>7))&0xff; buf[i*2+1]=pb[i]
    return bytes(b for b in buf if b!=0)

pl=PW.encode('latin-1'); pu=PW.encode('utf-16-le')
keys={}
for seed in (0xEC,0x00,0xFF):
    keys[f'sha1-il{seed:02x}-l']=hashlib.sha1(il(pl,seed)).digest()
    keys[f'sha256-il{seed:02x}-l']=hashlib.sha256(il(pl,seed)).digest()
    keys[f'sha256-il{seed:02x}-u']=hashlib.sha256(il(pu,seed)).digest()
keys['sha1(l)']=hashlib.sha1(pl).digest()
keys['sha1(sha1(l))']=hashlib.sha1(hashlib.sha1(pl).digest()).digest()
keys['md5x2']=hashlib.md5(hashlib.md5(pl).digest()).digest()
keys['rawpad']=pl.ljust(16,b'\0')
keys['rawrep']=(pl*8)[:16]
keys['rawpad32']=pl.ljust(32,b'\0')
keys['sha256(l)']=hashlib.sha256(pl).digest()
keys['sha256(u)']=hashlib.sha256(pu).digest()

res=[]
for name,k in keys.items():
    for klen in (16,32):
        if len(k)<klen: continue
        kk=k[:klen]
        # junorouse cfb (reg=0)
        if klen in (16,32):
            try:
                g=good(H._hwp_cfb_decrypt(kk,payload))
                if g: res.append((name,klen,'jcfb',g))
            except Exception: pass
        d16=payload[:len(payload)//16*16]
        for mdn,mk in [('cbc0',modes.CBC(b'\0'*16)),('cfb0',modes.CFB(b'\0'*16)),
                       ('ctr0',modes.CTR(b'\0'*16)),('ecb',modes.ECB()),('ofb0',modes.OFB(b'\0'*16))]:
            try:
                de=Cipher(algorithms.AES(kk),mk,backend=default_backend()).decryptor()
                g=good(de.update(d16))
                if g: res.append((name,klen,mdn,g))
            except Exception: pass
print("REAL/long hits:",len(res))
for r in res: print("  ",r)
print("done")
o2.close()
