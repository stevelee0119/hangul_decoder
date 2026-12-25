import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, hashlib, zlib
from cryptography.hazmat.decrepit.ciphers.algorithms import SEED
from cryptography.hazmat.primitives.ciphers import Cipher, modes, algorithms
from cryptography.hazmat.backends import default_backend

PW='89612!'
o2=olefile.OleFileIO('rev/mob/memo2.hwp')
S=o2.openstream('BodyText/Section0').read()
payload=S[:-16]; payload=payload[:len(payload)//16*16]
GT=bytes.fromhex('42008001')
def ok(dec):
    try: inf=zlib.decompressobj(-15).decompress(dec)
    except: return None
    if len(inf)>=800 and inf[:4]==GT: return ('REAL',len(inf))
    return None

def hnchash(units):          # hash=hash*33+ch
    h=0
    for c in units: h=((h*33)+c)&0xffffffff
    return h
def units_u16(s): 
    b=s.encode('utf-16-le'); return [b[i]|(b[i+1]<<8) for i in range(0,len(b),2)]
def units_b(s,enc): return list(s.encode(enc))

seeds={}
seeds['hnc_u16']=hnchash(units_u16(PW))
seeds['hnc_ascii']=hnchash(units_b(PW,'ascii'))
# also plain sum/other? keep two

def lcg_bytes(seed,n,variant):
    s=seed&0xffffffff; out=[]
    for _ in range(n):
        s=(s*214013+2531011)&0xffffffff
        if variant=='hi8': out.append((s>>16)&0xff)
        elif variant=='rand15': out.append(((s>>16)&0x7fff)&0xff)
        elif variant=='lo8': out.append(s&0xff)
        elif variant=='b2432': out.append((s>>24)&0xff)
    return bytes(out)

def dec_seed(key,data,mode,iv=b'\0'*16):
    m={'ecb':modes.ECB(),'cbc':modes.CBC(iv),'cfb':modes.CFB(iv),'ofb':modes.OFB(iv)}[mode]
    return Cipher(SEED(key),m,backend=default_backend()).decryptor().update(data)
def dec_aes(key,data,mode,iv=b'\0'*16):
    m={'ecb':modes.ECB(),'cbc':modes.CBC(iv),'cfb':modes.CFB(iv),'ofb':modes.OFB(iv)}[mode]
    return Cipher(algorithms.AES(key),m,backend=default_backend()).decryptor().update(data)

hits=[]
for sn,seed in seeds.items():
    for var in ('hi8','rand15','lo8','b2432'):
        kb=lcg_bytes(seed,32,var)
        for klen,cipher in ((16,'seed'),(16,'aes'),(32,'aes')):
            key=kb[:klen]
            for mode in ('ecb','cbc','cfb','ofb'):
                try:
                    d=dec_seed(key,payload,mode) if cipher=='seed' else dec_aes(key,payload,mode)
                except Exception: continue
                r=ok(d)
                if r: hits.append((sn,var,cipher,klen,mode,r))
        # also raw XOR keystream (in case not block cipher)
    # XOR test
    ks=lcg_bytes(seed,len(payload),'hi8')
    x=bytes(a^b for a,b in zip(payload,ks)); r=ok(x)
    if r: hits.append((sn,'xor-hi8',r))
print("HITS:",len(hits))
for h in hits: print("  ",h)
o2.close()
