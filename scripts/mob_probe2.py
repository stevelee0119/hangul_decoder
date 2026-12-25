import olefile, struct, zlib, hashlib, math

def ent(b):
    if not b: return 0
    from collections import Counter
    c=Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

o1=olefile.OleFileIO('rev/mob/memo1.hwp'); o2=olefile.OleFileIO('rev/mob/memo2.hwp')
def rd(o,n): return o.openstream(n).read()

print("=== FileHeader 256B diff ===")
f1=rd(o1,'FileHeader'); f2=rd(o2,'FileHeader')
for off in range(0,256,16):
    a=f1[off:off+16]; b=f2[off:off+16]
    mark="" if a==b else "  <-- DIFF"
    if a!=b or off<80:
        print("  %3d: %s | %s%s"%(off,a.hex(),b.hex(),mark))

print("\n=== memo1 streams: decompress test (unencrypted) ===")
for n in ['DocInfo','BodyText/Section0','Scripts/JScriptVersion']:
    d=rd(o1,n)
    try:
        inf=zlib.decompressobj(-15).decompress(d)
        print("  %-22s comp=%d inflate_ok len=%d head=%s"%(n,len(d),len(inf),inf[:12].hex()))
    except Exception as e:
        print("  %-22s comp=%d inflate FAIL %s"%(n,len(d),e))

print("\n=== length + entropy compare (plain vs enc) ===")
for n in ['DocInfo','BodyText/Section0','BinData/BIN0001.png','Scripts/DefaultJScript','Scripts/JScriptVersion','HwpSummaryInformation','DocOptions/_LinkDoc']:
    try: d1=rd(o1,n)
    except: d1=None
    try: d2=rd(o2,n)
    except: d2=None
    l1=len(d1) if d1 is not None else -1
    l2=len(d2) if d2 is not None else -1
    e1=round(ent(d1),2) if d1 else 0
    e2=round(ent(d2),2) if d2 else 0
    same = (d1==d2) if (d1 is not None and d2 is not None) else False
    delta = (l2-l1) if (l1>=0 and l2>=0) else None
    print("  %-24s plain=%5d(H%.2f) enc=%5d(H%.2f) d=%s same=%s"%(n,l1,e1,l2,e2,delta,same))

print("\n=== memo2 encrypted stream heads/tails (look for salt/prefix/const) ===")
for n in ['DocInfo','BodyText/Section0','Scripts/JScriptVersion','Scripts/DefaultJScript']:
    d=rd(o2,n)
    print("  %-22s len=%d"%(n,len(d)))
    print("     head32:", d[:32].hex())
    print("     tail16:", d[-16:].hex())
o1.close(); o2.close()
