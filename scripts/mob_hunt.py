import sys; sys.path.insert(0,"/home/claude/hwp_recover")
import olefile
o1=olefile.OleFileIO('rev/mob/memo1.hwp'); o2=olefile.OleFileIO('rev/mob/memo2.hwp')
def rd(o,n): return o.openstream(n).read()

print("=== memo2 FileHeader full 256B (non-zero regions) ===")
f2=rd(o2,'FileHeader')
for off in range(0,256,16):
    chunk=f2[off:off+16]
    if any(chunk): print("  %3d: %s"%(off,chunk.hex()))

print("\n=== memo1 FileHeader full 256B (non-zero regions) ===")
f1=rd(o1,'FileHeader')
for off in range(0,256,16):
    chunk=f1[off:off+16]
    if any(chunk): print("  %3d: %s"%(off,chunk.hex()))

print("\n=== each memo2 enc stream: first16 + last16 ===")
for n in ['DocInfo','BodyText/Section0','BinData/BIN0001.png','Scripts/DefaultJScript','Scripts/JScriptVersion']:
    d=rd(o2,n)
    print("  %-24s len=%d"%(n,len(d)))
    print("     first16: %s"%d[:16].hex())
    print("     last16 : %s   [-8:-4]=%s"%(d[-16:].hex(), d[-8:-4].hex()))

print("\n=== search 38a4ce59 positions in each stream ===")
pat=bytes.fromhex('38a4ce59')
for n in ['DocInfo','BodyText/Section0','BinData/BIN0001.png','Scripts/DefaultJScript','Scripts/JScriptVersion']:
    d=rd(o2,n); pos=[]; i=d.find(pat)
    while i!=-1: pos.append(i); i=d.find(pat,i+1)
    print("  %-24s len=%d  38a4ce59 at %s (len-pos=%s)"%(n,len(d),pos,[len(d)-p for p in pos]))

print("\n=== also search memo1 (plaintext) for 38a4ce59 ===")
for n in ['DocInfo','BodyText/Section0']:
    d=rd(o1,n); print("  %-24s found=%s"%(n, d.find(pat)))
o1.close(); o2.close()
