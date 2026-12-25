import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, hashlib, sys
import hwp_recover as H
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

PW='89612!'
o1=olefile.OleFileIO('rev/mob/memo1.hwp'); o2=olefile.OleFileIO('rev/mob/memo2.hwp')
P=o1.openstream('BodyText/Section0').read()           # plaintext compressed (734)
C=o2.openstream('BodyText/Section0').read()           # enc (752)
print("P(plain comp) len=%d  C(enc) len=%d"%(len(P),len(C)))
payload=C[:len(P)]                                    # align to plaintext length
def matchlen(a,b):
    n=min(len(a),len(b)); i=0
    while i<n and a[i]==b[i]: i+=1
    return i

def ecb_enc(key,blk):
    e=Cipher(algorithms.AES(key),modes.ECB(),backend=default_backend()).encryptor()
    return e.update(blk)+e.finalize()

print("\n--- 1) PC junorouse (latin-1 key) ---")
key=H._hwp_derive_key(PW)
dec=H._hwp_cfb_decrypt(key, payload)
m=matchlen(dec,P)
print("   key=%s  match=%d/%d  dec_head=%s plain_head=%s"%(key.hex(),m,len(P),dec[:12].hex(),P[:12].hex()))

# recover keystream directly: ks = P ^ C  (valid for any additive/CFB stream over same-offset payload)
ks=bytes(a^b for a,b in zip(P,payload))
print("\n--- keystream (P ^ C) head ---")
print("   ks[:32]=",ks[:32].hex())
# If pure stream cipher independent of data, ks for DocInfo etc would be same prefix. check another stream:
P2=o1.openstream('Scripts/DefaultJScript').read()  # 16
C2=o2.openstream('Scripts/DefaultJScript').read()  # 32
ks2=bytes(a^b for a,b in zip(P2,C2[:len(P2)]))
print("   DefaultJScript ks2[:16]=",ks2[:16].hex())
print("   (BodyText ks[:16] vs ks2[:16] same prefix? ->", ks[:16]==ks2[:16],")")

print("\n--- 2) variants of key derivation, test via junorouse-CFB match ---")
cands={}
# a) utf-16le password in interleave
def derive_utf16(password):
    pw=password.encode('utf-16-le')
    buf=bytearray(160)
    for i in range(len(pw)):
        if i*2+1>=160: break
        prev=pw[i-1] if i else 0xEC
        buf[i*2]=((2*prev)|(prev>>7))&0xff; buf[i*2+1]=pw[i]
    return hashlib.sha1(bytes(b for b in buf if b!=0)).digest()[:16]
cands['utf16-interleave']=derive_utf16(PW)
# b) plain sha1(password latin1)[:16]
cands['sha1(pw-latin1)']=hashlib.sha1(PW.encode('latin-1')).digest()[:16]
# c) plain sha1(password utf16le)[:16]
cands['sha1(pw-utf16le)']=hashlib.sha1(PW.encode('utf-16-le')).digest()[:16]
# d) md5(pw)
cands['md5(pw-latin1)']=hashlib.md5(PW.encode('latin-1')).digest()
cands['md5(pw-utf16le)']=hashlib.md5(PW.encode('utf-16-le')).digest()
# e) sha256(pw)[:16]
cands['sha256(pw-latin1)[:16]']=hashlib.sha256(PW.encode('latin-1')).digest()[:16]

for name,k in cands.items():
    d=H._hwp_cfb_decrypt(k,payload)
    print("   %-24s key=%s match=%d"%(name,k.hex(),matchlen(d,P)))

print("\n--- 3) maybe AES-128-ECB directly (no CFB) with junorouse key ---")
d=bytearray()
for off in range(0,len(payload)-15,16):
    de=Cipher(algorithms.AES(key),modes.ECB(),backend=default_backend()).decryptor()
    d+=de.update(payload[off:off+16])+de.finalize()
print("   ECB junorouse-key match=%d head=%s"%(matchlen(bytes(d),P),bytes(d)[:12].hex()))

print("\n--- 4) AES-128-CBC IV=0 junorouse key ---")
de=Cipher(algorithms.AES(key),modes.CBC(b'\0'*16),backend=default_backend()).decryptor()
dd=de.update(payload[:len(payload)//16*16]); 
print("   CBC iv0 match=%d head=%s"%(matchlen(dd,P),dd[:12].hex()))
o1.close(); o2.close()
