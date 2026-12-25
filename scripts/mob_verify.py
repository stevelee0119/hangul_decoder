import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, zlib
from Crypto.Cipher import DES

def rol8(v): return ((v<<1)|(v>>7))&0xff
def hwp_mobile_key(pw):
    pwb=pw.encode('utf-16-le')
    buf=bytearray(8)
    for i,b in enumerate(pwb):
        buf[i%7]=rol8(buf[i%7]^b)
    dest=bytearray(8); w11=0
    for w8 in range(56):
        bit=(buf[w8>>3]>>(7-(w8&7)))&1
        if (w11&7)==7: w11+=1
        if bit: dest[w11>>3]|=(0x80>>(w11&7))
        w11+=1
    return bytes(dest)

def dec_stream(data,key):
    payload=data[:-16] if len(data)>16 else data
    payload=payload[:len(payload)//8*8]
    return DES.new(key,DES.MODE_ECB).decrypt(payload)

PW='89612!'; key=hwp_mobile_key(PW)
print("DES key:",key.hex())
o1=olefile.OleFileIO('rev/mob/memo1.hwp'); o2=olefile.OleFileIO('rev/mob/memo2.hwp')
for n in ['DocInfo','BodyText/Section0','BinData/BIN0001.png','Scripts/DefaultJScript','Scripts/JScriptVersion']:
    enc=o2.openstream(n).read()
    dec=dec_stream(enc,key)
    try:
        inf=zlib.decompressobj(-15).decompress(dec)
        oks="inflate OK len=%d head=%s"%(len(inf),inf[:8].hex())
    except Exception as e:
        inf=None; oks="inflate FAIL (%s)"%e
    # compare to memo1 plaintext where available
    cmp=""
    try:
        p1=zlib.decompressobj(-15).decompress(o1.openstream(n).read())
        if inf is not None:
            cmp=" | vs memo1: %s"%("EXACT MATCH" if inf==p1 else ("prefix match %d"%(sum(1 for a,b in zip(inf,p1) if a==b)) ))
    except: pass
    print("  %-24s %s%s"%(n,oks,cmp))
o1.close(); o2.close()
