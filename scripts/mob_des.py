import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile, zlib
from Crypto.Cipher import DES

PW='89612!'
o2=olefile.OleFileIO('rev/mob/memo2.hwp')
S=o2.openstream('BodyText/Section0').read()
payload=S[:-16]; payload=payload[:len(payload)//8*8]
GT=bytes.fromhex('42008001')
def ok(dec):
    try: inf=zlib.decompressobj(-15).decompress(dec)
    except: return None
    if len(inf)>=800 and inf[:4]==GT: return ('REAL',len(inf),inf[:8].hex())
    return None

def rol8(v): return ((v<<1)|(v>>7))&0xff

def compress(pwbytes):
    buf=bytearray(8)
    for i,b in enumerate(pwbytes):
        idx=i%7
        buf[idx]=rol8(buf[idx]^b)
    return bytes(buf)

def bitspread(src8):
    # 56 src bits (bytes0..6 MSB-first) -> dest 8 bytes, dest positions skip every 8th bit (parity)
    dest=bytearray(8)
    w11=0
    for w8 in range(56):
        srcbit=(src8[w8>>3]>>(7-(w8&7)))&1
        # advance w11 past parity positions
        if (w11&7)==7: w11+=1
        if srcbit: dest[w11>>3]|=(0x80>>(w11&7))
        w11+=1
    return bytes(dest)

pwb=PW.encode('utf-16-le')
comp=compress(pwb)
keycands={
 'comp8':comp,
 'bitspread':bitspread(comp),
}
# also try ascii-byte password compression
comp_a=compress(PW.encode('latin-1'))
keycands['comp8_ascii']=comp_a
keycands['bitspread_ascii']=bitspread(comp_a)

hits=[]
for kn,key in keycands.items():
    for mode,factory in [('ecb',lambda k:DES.new(k,DES.MODE_ECB)),
                         ('cbc',lambda k:DES.new(k,DES.MODE_CBC,b'\0'*8)),
                         ('cfb',lambda k:DES.new(k,DES.MODE_CFB,b'\0'*8,segment_size=64)),
                         ('ofb',lambda k:DES.new(k,DES.MODE_OFB,b'\0'*8))]:
        try: d=factory(key).decrypt(payload)
        except Exception as e: 
            continue
        r=ok(d)
        print("  %-16s %-4s -> %s"%(kn,mode,r))
        if r: hits.append((kn,mode,key.hex(),r))
print("HITS:",hits)
o2.close()
