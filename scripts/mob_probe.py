import olefile, struct, sys, zlib, hashlib

def info(path):
    print("="*60); print(path)
    ole=olefile.OleFileIO(path)
    names=["/".join(s) for s in ole.listdir()]
    fh=ole.openstream("FileHeader").read()
    sig=fh[:32]
    ver=struct.unpack("<I",fh[32:36])[0]
    flags=struct.unpack("<I",fh[36:40])[0]
    # FileHeader signature text + version + flags
    print("sig:", sig[:17])
    print("version bytes:", fh[32:36].hex(), "-> %d.%d.%d.%d"%(fh[35],fh[34],fh[33],fh[32]))
    print("flags: 0x%08x  compressed=%d password=%d distribute=%d"%(flags,flags&1,(flags>>1)&1,(flags>>2)&1))
    # app/ extra after flags
    print("FileHeader bytes 40..80:", fh[40:80].hex())
    print("streams:")
    for n in names:
        try:
            d=ole.openstream(n).read()
            print("   %-24s %6d  head=%s"%(n,len(d),d[:16].hex()))
        except Exception as e:
            print("   %-24s ERR %s"%(n,e))
    ole.close()

for p in sys.argv[1:]:
    info(p)
