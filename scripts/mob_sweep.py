import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, hashlib, itertools
import hwp_recover as H
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

PW='89612!'
o1=olefile.OleFileIO('rev/mob/memo1.hwp'); o2=olefile.OleFileIO('rev/mob/memo2.hwp')
P=o1.openstream('BodyText/Section0').read()
C=o2.openstream('BodyText/Section0').read()
payload=C[:len(P)]
pl16=payload[:len(payload)//16*16]
Pl16=P[:len(pl16)]
def ml(a,b):
    n=min(len(a),len(b)); i=0
    while i<n and a[i]==b[i]: i+=1
    return i

encs={'latin1':PW.encode('latin-1'),'utf16le':PW.encode('utf-16-le'),
      'utf16be':PW.encode('utf-16-be'),'utf8':PW.encode('utf-8'),
      'cp949':PW.encode('cp949')}

def interleave(pwbytes, seed=0xEC):
    buf=bytearray(160)
    for i in range(len(pwbytes)):
        if i*2+1>=160: break
        prev=pwbytes[i-1] if i else seed
        buf[i*2]=((2*prev)|(prev>>7))&0xff; buf[i*2+1]=pwbytes[i]
    return bytes(b for b in buf if b!=0)

keys={}
for en,pb in encs.items():
    keys[f'sha1-il:{en}']=hashlib.sha1(interleave(pb)).digest()
    keys[f'sha1:{en}']=hashlib.sha1(pb).digest()
    keys[f'sha256:{en}']=hashlib.sha256(pb).digest()
    keys[f'md5:{en}']=hashlib.md5(pb).digest()
    keys[f'sha256-il:{en}']=hashlib.sha256(interleave(pb)).digest()

def try_modes(name,k):
    best=[]
    for klen in (16,24,32):
        if len(k)<klen: continue
        kk=k[:klen]
        # junorouse 1-bit CFB
        try:
            d=H._hwp_cfb_decrypt(kk,payload); best.append((ml(d,P),f'{name}|k{klen}|jcfb'))
        except Exception: pass
        # standard modes iv0
        for mdname,mk in [('ecb',modes.ECB()),('cbc',modes.CBC(b'\0'*16)),
                          ('cfb',modes.CFB(b'\0'*16)),('ofb',modes.OFB(b'\0'*16)),
                          ('ctr',modes.CTR(b'\0'*16))]:
            try:
                de=Cipher(algorithms.AES(kk),mk,backend=default_backend()).decryptor()
                dd=de.update(pl16)
                best.append((ml(dd,Pl16),f'{name}|k{klen}|{mdname}'))
            except Exception: pass
    return best

all_res=[]
for name,k in keys.items():
    all_res+=try_modes(name,k)
all_res.sort(reverse=True)
print("TOP matches (match_bytes | scheme):")
for m,s in all_res[:15]:
    print("  %5d  %s"%(m,s))
print("\nmax possible =",len(P))
o1.close(); o2.close()
