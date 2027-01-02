"""최소 OLE2/CFB(Compound File Binary) 작성기.
olefile 은 읽기 전용이라, 복호화한 스트림으로 .hwp 를 다시 쓰기 위해 직접 구현.
512바이트 섹터(v3), 미니FAT(64바이트) 지원. HWP 처럼 작은 파일용.
"""
import struct

SECTOR = 512
MINISECTOR = 64
MINICUTOFF = 4096
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
DIFSECT = 0xFFFFFFFC
NOSTREAM = 0xFFFFFFFF


def _cfb_key(name):
    """CFB 디렉터리 정렬 키: 이름 길이 먼저, 그다음 대문자 UTF-16 코드유닛."""
    u = name.upper()
    return (len(u), [ord(c) for c in u])


class _Entry:
    def __init__(self, name, etype):
        self.name = name
        self.etype = etype  # 1=storage 2=stream 5=root
        self.data = b""
        self.children = []  # 하위 _Entry (storage/root)
        self.left = NOSTREAM
        self.right = NOSTREAM
        self.child = NOSTREAM
        self.start = ENDOFCHAIN
        self.size = 0
        self.idx = -1
        self.times = (0, 0)  # (생성, 수정) FILETIME — storage/root 전용


def _build_tree(entries):
    """정렬된 형제 리스트 → 균형 BST, 루트 인덱스 반환."""
    if not entries:
        return NOSTREAM
    entries = sorted(entries, key=lambda e: _cfb_key(e.name))

    def build(lo, hi):
        if lo > hi:
            return NOSTREAM
        mid = (lo + hi) // 2
        e = entries[mid]
        e.left = build(lo, mid - 1)
        e.right = build(mid + 1, hi)
        return e.idx

    return build(0, len(entries) - 1)


def write_ole(streams, out_path, root_clsid=b"\x00" * 16, storage_times=None):
    """streams: [(path, bytes)] (path 는 '/' 구분). out_path 에 OLE 파일 작성.
    storage_times: {저장소 경로: (생성, 수정) FILETIME 정수}. 루트는 ''. 없으면 0."""
    storage_times = storage_times or {}
    root = _Entry("Root Entry", 5)
    root.times = storage_times.get("", (0, 0))
    # 경로로 storage 트리 구성
    nodes = {(): root}

    def get_storage(parts):
        key = tuple(parts)
        if key in nodes:
            return nodes[key]
        parent = get_storage(parts[:-1])
        st = _Entry(parts[-1], 1)
        st.times = storage_times.get("/".join(parts), (0, 0))
        parent.children.append(st)
        nodes[key] = st
        return st

    for path, data in streams:
        parts = path.split("/")
        parent = get_storage(parts[:-1]) if len(parts) > 1 else root
        s = _Entry(parts[-1], 2)
        s.data = data
        s.size = len(data)
        parent.children.append(s)

    # 디렉터리 인덱스 부여 (0=root)
    all_entries = [root]

    def collect(st):
        for c in st.children:
            c.idx = len(all_entries)
            all_entries.append(c)
        for c in st.children:
            if c.etype == 1:
                collect(c)

    root.idx = 0
    collect(root)

    # 스트림을 big/small 로 분리
    big_streams = []   # (entry)
    small_streams = []
    for e in all_entries:
        if e.etype == 2:
            (small_streams if e.size < MINICUTOFF else big_streams).append(e)

    # --- 미니스트림 구성 ---
    mini_data = bytearray()
    minifat = []  # 미니섹터 체인
    for e in small_streams:
        nsec = (e.size + MINISECTOR - 1) // MINISECTOR or 1
        first = len(minifat)
        for k in range(nsec):
            minifat.append(len(minifat) + 1 if k < nsec - 1 else ENDOFCHAIN)
        e.start = first if e.size > 0 else ENDOFCHAIN
        if e.size == 0:
            # 빈 스트림: 체인 없음
            minifat = minifat[:first]
        chunk = e.data + b"\x00" * (nsec * MINISECTOR - e.size)
        mini_data += chunk
    # 미니FAT 섹터 수
    minifat_bytes = b"".join(struct.pack("<I", x) for x in minifat)
    minifat_bytes += b"\xff" * ((-len(minifat_bytes)) % SECTOR)
    n_minifat_sectors = len(minifat_bytes) // SECTOR

    # --- 섹터 배치 ---
    # 디렉터리 섹터 수
    n_dir = (len(all_entries) + 3) // 4  # 4 entries/sector
    dir_bytes_len = n_dir * SECTOR

    # big 스트림 데이터 + 미니스트림(=root 데이터) 섹터
    def nsectors(nbytes):
        return (nbytes + SECTOR - 1) // SECTOR

    # 섹터 할당 순서: [big streams...][mini stream][minifat][directory]
    fat = []  # FAT 엔트리

    def alloc_chain(nbytes):
        n = nsectors(nbytes) if nbytes > 0 else 0
        if n == 0:
            return ENDOFCHAIN, 0
        first = len(fat)
        for k in range(n):
            fat.append(len(fat) + 1 if k < n - 1 else ENDOFCHAIN)
        return first, n

    sector_payloads = []  # (first_sector, padded_bytes)

    for e in big_streams:
        first, n = alloc_chain(e.size)
        e.start = first
        pad = e.data + b"\x00" * (n * SECTOR - e.size)
        sector_payloads.append((first, pad))

    # 미니스트림 (root 엔트리가 소유)
    mini_pad = bytes(mini_data) + b"\x00" * ((-len(mini_data)) % SECTOR)
    if len(mini_pad) > 0:
        mfirst, mn = alloc_chain(len(mini_pad))
        root.start = mfirst
        root.size = len(mini_data)
        sector_payloads.append((mfirst, mini_pad))
    else:
        root.start = ENDOFCHAIN
        root.size = 0

    # 미니FAT 섹터
    if n_minifat_sectors > 0:
        mffirst, mfn = alloc_chain(len(minifat_bytes))
        sector_payloads.append((mffirst, minifat_bytes))
        minifat_start = mffirst
    else:
        minifat_start = ENDOFCHAIN

    # 디렉터리 섹터
    dirfirst, dirn = alloc_chain(dir_bytes_len)
    dir_start = dirfirst

    # FAT·DIFAT 섹터 수를 수렴 계산 (FAT 섹터는 FATSECT, DIFAT 섹터는 DIFSECT 로 FAT 에 표시).
    n_data_sectors = len(fat)

    def compute_fat_difat(data_sectors):
        nfs = 1
        while True:
            ndf = 0 if nfs <= 109 else (nfs - 109 + 126) // 127
            total = data_sectors + nfs + ndf
            need = (total + 127) // 128  # 128 엔트리/FAT섹터
            if need <= nfs:
                return nfs, ndf
            nfs = need

    n_fat_sectors, n_difat_sectors = compute_fat_difat(n_data_sectors)
    # FAT 섹터 → DIFAT 섹터 순으로 데이터 섹터 뒤에 배치
    fat_sector_ids = list(range(n_data_sectors, n_data_sectors + n_fat_sectors))
    difat_sector_ids = list(range(n_data_sectors + n_fat_sectors,
                                  n_data_sectors + n_fat_sectors + n_difat_sectors))
    # FAT 배열을 확장: 데이터 섹터(이미 fat에 있음) + FAT 섹터 + DIFAT 섹터
    for sid in fat_sector_ids:
        while len(fat) <= sid:
            fat.append(FREESECT)
        fat[sid] = FATSECT
    for sid in difat_sector_ids:
        while len(fat) <= sid:
            fat.append(FREESECT)
        fat[sid] = DIFSECT
    # FAT 배열 길이를 128 배수로 패딩
    total_sectors = n_data_sectors + n_fat_sectors + n_difat_sectors
    while len(fat) < total_sectors:
        fat.append(FREESECT)
    while len(fat) % 128 != 0:
        fat.append(FREESECT)

    # --- 디렉터리 트리 구성 ---
    for st in [e for e in all_entries if e.etype in (1, 5)]:
        st.child = _build_tree(st.children)

    # --- 바이트 조립 ---
    # 데이터 영역: 섹터 0..total_sectors-1
    data_area = bytearray(b"\x00" * (total_sectors * SECTOR))

    def put_sector(sid, payload):
        data_area[sid * SECTOR:sid * SECTOR + len(payload)] = payload

    # 스트림/미니/미니FAT 페이로드 기록 (체인은 연속 할당했으므로 그대로)
    for first, pad in sector_payloads:
        put_sector(first, pad)
    # 디렉터리 바이트
    dir_bytes = bytearray()
    for e in all_entries:
        nm = e.name.encode("utf-16-le")[:62]
        nm_field = nm + b"\x00" * (64 - len(nm))
        nmlen = len(nm) + 2
        color = 1  # black
        ent = struct.pack(
            "<64sHBBIII16sIQQ IQ".replace(" ", ""),
            nm_field, nmlen, e.etype, color,
            e.left, e.right, e.child,
            root_clsid if e.etype == 5 else b"\x00" * 16,
            0, e.times[0], e.times[1],
            e.start if e.start is not None else ENDOFCHAIN,
            e.size,
        )
        dir_bytes += ent
    # 미사용 디렉터리 슬롯: MS-CFB §2.6.3 규격상 Left/Right/Child = NOSTREAM(0xFFFFFFFF),
    # objectType = 0(unknown). 0 패딩(루트를 가리킴)은 규격 위반이므로 빈 엔트리로 채운다.
    empty_entry = struct.pack(
        "<64sHBBIII16sIQQIQ",
        b"\x00" * 64, 0, 0, 0,
        NOSTREAM, NOSTREAM, NOSTREAM,
        b"\x00" * 16, 0, 0, 0, 0, 0,
    )
    while len(dir_bytes) < dir_bytes_len:
        dir_bytes += empty_entry
    # 디렉터리 섹터에 기록
    put_sector(dir_start, bytes(dir_bytes))

    # FAT 섹터 내용 기록
    fat_bytes = b"".join(struct.pack("<I", x) for x in fat)
    for i, sid in enumerate(fat_sector_ids):
        put_sector(sid, fat_bytes[i * SECTOR:(i + 1) * SECTOR])

    # DIFAT 섹터 내용 기록 (109개 초과 FAT 섹터 ID 체인)
    for k, dsid in enumerate(difat_sector_ids):
        chunk = fat_sector_ids[109 + k * 127:109 + (k + 1) * 127]
        chunk += [FREESECT] * (127 - len(chunk))
        nxt = difat_sector_ids[k + 1] if k + 1 < n_difat_sectors else ENDOFCHAIN
        put_sector(dsid, struct.pack("<128I", *(chunk + [nxt])))

    # --- 헤더 ---
    difat = fat_sector_ids[:109] + [FREESECT] * max(0, 109 - len(fat_sector_ids))
    first_difat = difat_sector_ids[0] if n_difat_sectors > 0 else ENDOFCHAIN
    header = struct.pack(
        "<8s16sHHHHH6xIIIIIIIII",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"\x00" * 16,
        0x003E, 0x0003, 0xFFFE,
        0x0009, 0x0006,
        0,           # num directory sectors (v3=0)
        n_fat_sectors,
        dir_start,
        0,           # transaction signature
        MINICUTOFF,
        minifat_start,
        n_minifat_sectors,
        first_difat,
        n_difat_sectors,
    )
    header += b"".join(struct.pack("<I", x) for x in difat)
    assert len(header) == SECTOR, len(header)

    with open(out_path, "wb") as f:
        f.write(header)
        f.write(bytes(data_area))
