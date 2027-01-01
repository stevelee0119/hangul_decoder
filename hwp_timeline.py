"""HWP 5.0 문서 안에 남은 시각을 모아 타임라인으로 정리한다.

근거: 박세율, 「HWP 파일의 포렌식 아티펙트 연구」(고려대 석사논문, 2021). 원리만 참고한 독자 구현.
web/hwp_timeline.js 와 같은 규칙을 쓰며, 두 결과가 같은지 tests/test_timeline.py 가 확인한다.
"""
import csv
import hashlib
import io
import os
import re
import struct
import zlib
from datetime import datetime, timedelta

import hwp_recover as E

KST_MS = 9 * 3600 * 1000
TICK = 1_000_000            # 개체번호 1 = 0.1초
WRAP = 1 << 30              # 개체번호의 시각 부분은 하위 30비트(약 1,242.8일마다 반복)
SLACK = 6000                # 기준 시각 초과 허용·같은 실행으로 묶는 간격: 10분(임의 기준)
SMALL_ID = 0x10000          # 이보다 작은 번호는 시각이 아닌 일련번호로 본다(임의 기준)
GAP = 60                    # 교차 점검에서 차이로 보고할 최소 초(임의 기준)
# 서식 파일·편집기가 넣는 고정 시각(논문 12·26쪽)
FIXED_TIMES = {"2000-09-27 13:54:31", "2010-02-09 16:07:18", "2004-11-09 15:23:46",
               "2004-11-10 00:23:46", "2001-12-12 18:47:23"}
FIXED_TEXT_DATES = {"2000-09-27 13:54:31", "2006-07-17 07:00:00", "2010-02-11 20:38:58",
                    "2011-04-20 22:44:52", "2014-08-22 11:07:34", "2015-01-06 09:00:00",
                    "2017-08-03 16:55:39"}
FIXED_IDS = {0xA4CE6DF0, 0xA45C7D51, 0xAB4C31C4, 0x9BC1F689, 0xBA0994D2}
STORAGES = {"Root Entry", "BodyText", "BinData", "DocOptions", "Scripts", "XMLTemplate",
            "DocHistory", "ViewText"}
KINDS = ["문단", "표", "그림·도형", "수식", "필드"]
CTRL_KIND = {b"tbl ": "표", b"gso ": "그림·도형", b"eqed": "수식"}
HEADER = ["시각(한국시간)", "출처", "내용", "구분", "원시값", "비고"]


def _fmt(ft):
    """FILETIME → 한국시간 문자열. 표현할 수 없으면 None."""
    if not 0 < ft < 26 * 10**17:
        return None
    day = datetime(1601, 1, 1) + timedelta(milliseconds=ft // 10000 + KST_MS)
    return day.strftime("%Y-%m-%d %H:%M:%S.").rjust(20, "0") + "%03d" % (day.microsecond // 1000)


def _valid(ft):
    s = _fmt(ft)
    return s is not None and "1990" <= s[:4] <= "2100"


def _from_kst(y, mo, d, h, mi, s=0):
    """한국시간 → FILETIME. 없는 날짜면 None."""
    try:
        delta = datetime(y, mo, d, h, mi, s) - datetime(1601, 1, 1)
    except ValueError:
        return None
    return (delta.days * 86400 + delta.seconds) * 10**7 - KST_MS * 10000


def _clean(text):
    """문서에서 나온 문자열의 제어문자·방향 제어문자를 없애고 길이를 제한한다."""
    return re.sub("[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]+", " ", text).strip(" ")[:100]


def _u16(data):
    return data.decode("utf-16-le", "replace")


def _span(seconds):
    return "%d일 %d시간 %d분" % (seconds // 86400, seconds % 86400 // 3600, seconds % 3600 // 60)


def _records(data):
    pos = 0
    while pos + 4 <= len(data):
        head, = struct.unpack_from("<I", data, pos)
        size = head >> 20
        pos += 4
        if size == 0xFFF:
            if pos + 4 > len(data):
                return
            size, = struct.unpack_from("<I", data, pos)
            pos += 4
        if pos + size > len(data):
            return
        yield head & 0x3FF, data[pos:pos + size]
        pos += size


class _Report:
    def __init__(self):
        self.items, self.notes = [], []

    def add(self, ft, source, event, level, raw, note="", time=None):
        self.items.append((ft, {"time": time or _fmt(ft), "source": source, "event": event,
                                "level": level, "raw": raw, "note": note}))

    def filetime(self, ft, source, event, note=""):
        """기록된 FILETIME. 0은 '기록 없음', 범위를 벗어난 값은 점검 항목으로 보낸다."""
        if not ft:
            return
        if not _valid(ft):
            self.notes.append("%s의 '%s' 값이 비정상이라 제외함: %s" % (source, event, _fmt(ft) or "0x%016x" % ft))
            return
        fixed = _fmt(ft)[:19] in FIXED_TIMES
        if fixed:
            note = "서식 파일·편집기의 고정값으로, 실제 작성 시각이 아님" + ("; " + note if note else "")
        self.add(ft, source, event, "고정값" if fixed else "기록값", "0x%016x" % ft, note)

    def result(self):
        self.items.sort(key=lambda x: x[0])
        return {"events": [e for _, e in self.items], "notes": self.notes}


def build(streams, times, orphans=()):
    """streams={경로: 내용}, times={저장소: (생성, 수정)}, orphans=[(이름, 생성, 수정, 위치)]."""
    rep = _Report()
    header = streams.get("FileHeader", b"")
    packed = len(header) >= 40 and header[36] & 1
    locked = []

    def body(path):
        data = streams.get(path)
        if not data:
            return b""
        if len(data) > 16 and data[-8:-4] == E.HwpTarget._MAGIC:
            locked.append(path)
            return b""
        if packed:
            try:
                return zlib.decompressobj(-15).decompress(data)
            except zlib.error:
                rep.notes.append("%s 압축을 풀지 못해 제외함" % path)
                return b""
        return data

    # 1) 저장소 시각
    for path in sorted(times):
        name = path or "Root Entry"
        created, modified = times[path]
        rep.filetime(created, "저장소", name + " 생성")
        rep.filetime(modified, "저장소", "최종 저장(Root Entry 수정)" if not path else name + " 수정")
    root = times.get("", (0, 0))[1]

    # 2) 요약정보
    props = E._summary_props(streams.get("\x05HwpSummaryInformation", b""))
    text = {p: _clean(_u16(v)) for p, v in props.items() if isinstance(v, bytes)}
    stamp = {p: v for p, v in props.items() if isinstance(v, int)}
    created, modified, printed = (stamp.get(p, 0) for p in (12, 13, 11))
    rep.filetime(created, "요약정보", "문서 생성", "지은이: " + text[4] if text.get(4) else "")
    rep.filetime(modified, "요약정보", "마지막 저장", "마지막 저장한 사람: " + text[8] if text.get(8) else "")
    rep.filetime(printed, "요약정보", "마지막 출력")
    m = re.search("([0-9]{4})년 *([0-9]{1,2})월 *([0-9]{1,2})일[^0-9]*?(오전|오후) *([0-9]{1,2}):([0-9]{2}):([0-9]{2})",
                  text.get(20, ""))
    if m:
        y, mo, d, h, mi, s = (int(m.group(i)) for i in (1, 2, 3, 5, 6, 7))
        ft = _from_kst(y, mo, d, h % 12 + (12 if m.group(4) == "오후" else 0), mi, s) if h <= 12 else None
        if ft and _valid(ft):
            fixed = _fmt(ft)[:19] in FIXED_TEXT_DATES
            rep.add(ft, "요약정보", "문서 날짜 문자열", "고정값" if fixed else "기록값", m.group(0),
                    "서식 파일의 고정값으로, 실제 작성 시각이 아님" if fixed else "한국시간으로 간주")

    base = root if _valid(root) else modified if _valid(modified) else 0

    # 3) 미리보기 임시파일 이름: 스레드 번호 8자리 + MS-DOS 시각 4자리(UTC, 2초 단위)
    m = re.search(r"prv([0-9a-f]{8})([0-9a-f]{4})\.", _u16(streams.get("DocOptions/_LinkDoc", b"")), re.I)
    if m and base:
        v = int(m.group(2), 16)
        h, mi, s = v >> 11, v >> 5 & 63, (v & 31) * 2
        if h < 24 and mi < 60 and s < 60:
            day = 86400 * 10**7
            ft = base // day * day + (h * 3600 + mi * 60 + s) * 10**7
            if ft > base + SLACK * TICK:
                ft -= day
            rep.add(ft, "미리보기 경로", "마지막 편집 실행에서 처음 저장한 무렵", "추정", m.group(0)[:-1].lower(),
                    "시각만 기록되어 날짜는 최종 저장 시각에서 추정; 저장할 때마다 2초씩 늘어남")

    # 4) 본문: 개체번호와 메모
    ids, fixed_ids, small = {}, [], 0
    sections = sorted((p for p in streams if re.match("BodyText/Section[0-9]+$", p)), key=lambda p: int(p[16:]))
    for path in sections:
        for tag, rec in _records(body(path)):
            kind, iid = None, 0
            if tag == 66 and len(rec) >= 22:
                kind, iid = "문단", struct.unpack_from("<I", rec, 18)[0]
                if iid in FIXED_IDS:
                    fixed_ids.append("0x%08x" % iid)
                    continue
            elif tag == 71 and len(rec) >= 4:
                ctrl = rec[3::-1]
                if ctrl in CTRL_KIND and len(rec) >= 40:
                    kind, iid = CTRL_KIND[ctrl], struct.unpack_from("<I", rec, 36)[0]
                elif ctrl[:1] == b"%" and len(rec) >= 11:
                    end = 11 + 2 * struct.unpack_from("<H", rec, 9)[0]
                    m = re.match("MEMO/[^/]*/[^/]*/([0-9]{1,10})/([0-9]{1,10})/([^/]*)/", _u16(rec[11:end]))
                    if m:
                        rep.filetime(int(m.group(2)) << 32 | int(m.group(1)), "메모",
                                     "메모 작성: " + (_clean(m.group(3)) or "작성자 없음"))
                    if len(rec) >= end + 4:
                        kind, iid = "필드", struct.unpack_from("<I", rec, end)[0]
            if not iid & (WRAP - 1):
                continue
            if iid & (WRAP - 1) < SMALL_ID:
                small += 1
            else:
                ids.setdefault(iid, kind)
    if fixed_ids:
        rep.notes.append("한글 서식의 고정 문단번호라 시각으로 풀지 않음: " + ", ".join(sorted(set(fixed_ids))))
    if small:
        rep.notes.append("시각이 아닌 일련번호로 보이는 개체번호 %d개를 제외함" % small)
    if ids and not base:
        rep.notes.append("기준이 될 최종 저장 시각이 없어 개체번호 %d개를 시각으로 풀지 못함" % len(ids))
    elif ids:
        limit = base // TICK + SLACK
        ticks = []
        for iid, kind in ids.items():
            t = limit // WRAP * WRAP + (iid & (WRAP - 1))
            ticks.append((t if t <= limit else t - WRAP, iid, kind))
        ticks.sort()
        groups = []
        for t in ticks:
            if not groups or t[0] - groups[-1][-1][0] > SLACK:
                groups.append([])
            groups[-1].append(t)
        for g in groups:
            count = ", ".join("%s %d" % (k, n) for k in KINDS for n in [sum(t[2] == k for t in g)] if n)
            raw = "0x%08x" % g[0][1] + ("~0x%08x" % g[-1][1] if len(g) > 1 else "")
            rep.add(g[0][0] * TICK, "개체번호", "개체 %d개(%s)를 만든 편집 실행" % (len(g), count), "추정", raw,
                    "한 주기 전이면 " + _fmt((g[0][0] - WRAP) * TICK)[:19])

    # 5) 변경 추적(DocInfo)
    names, changes = [], {}
    for tag, rec in _records(body("DocInfo")):
        if tag == 97 and len(rec) >= 4:
            names.append(_clean(_u16(rec[4:4 + 2 * struct.unpack_from("<I", rec)[0]])))
        elif tag == 96 and len(rec) >= 18:
            *when, who = struct.unpack_from("<5HI", rec, 4)
            ft = _from_kst(*when) if when[0] >= 1990 else None
            if ft and _valid(ft):
                changes.setdefault((ft, who), []).append(rec[:18].hex())
    for (ft, who), raws in changes.items():
        rep.add(ft, "변경 추적", "변경 %d건(검토자ID %d)" % (len(raws), who), "기록값", raws[0],
                "분 단위 기록; 시간대는 확인되지 않아 기록값 그대로 표시", _fmt(ft)[:16])
    if names:
        rep.notes.append("변경 추적 검토자(기록 순서): %s. 검토자ID가 0부터인지 1부터인지 확인되지 않아 이름과 연결하지 않음"
                         % ", ".join(names))

    # 6) 배포용 문서: 난수 씨앗이 설정 당시의 time() 값
    view = streams.get("ViewText/Section0", b"")
    if len(view) >= 8 and struct.unpack_from("<I", view)[0] & 0x3FF == 28:
        seed, = struct.unpack_from("<I", view, 4)
        ft = (seed + 11644473600) * 10**7
        if seed and _valid(ft):
            rep.add(ft, "배포용 문서", "배포용 문서로 설정", "추정", "0x%08x" % seed, "난수 씨앗을 시각으로 해석")

    # 7) 미할당 영역에 남은 이전 디렉터리 항목
    for name, c, m, where in orphans:
        for ft, what in ((c, "생성"), (m, "수정")):
            if _valid(ft):
                rep.add(ft, "미할당 영역", "이전 %s 항목의 %s 시각" % (name, what), "기록값", "0x%016x" % ft,
                        "파일 위치 0x%x; 과거 저장의 흔적일 수 있음" % where)

    # 점검
    if locked:
        rep.notes.append("암호가 해제되지 않아 본문의 개체번호·메모·변경 추적은 포함하지 않음")
    if _valid(root) and _valid(modified) and abs(root - modified) >= GAP * 10**7:
        rep.notes.append("최종 저장 시각이 Root Entry와 요약정보에서 %s 차이 남: 다른 자료와 교차 확인 필요(이것만으로 변조라고 단정할 수 없음)"
                         % _span(abs(root - modified) // 10**7))
    media = times.get("BinData", (0, 0))[1]
    if _valid(root) and _valid(media) and root - media >= GAP * 10**7:
        rep.notes.append("BinData 수정이 최종 저장보다 %s 앞섬: 그때 그림 등을 넣거나 뺀 별도 편집이 있었을 수 있음"
                         % _span((root - media) // 10**7))
    if _valid(modified) and modified == printed and modified % 10**7 == 0:
        rep.notes.append("마지막 저장과 출력 시각이 초 단위로 같음: 폴라리스 오피스에서 저장했을 가능성이 있으며, 그 경우 개체번호 추정은 쓸 수 없음")
    rep.notes.append("모든 시각은 작성한 컴퓨터의 시계에 따르며, '추정'은 단독 증거로 쓰지 말고 다른 자료와 교차 확인할 것")
    return rep.result()


def _orphans(data, ole, times):
    """FAT 에서 쓰이지 않는 섹터에 남은 저장소 디렉터리 항목."""
    size, out = ole.sector_size, []
    for sect in range(max(0, len(data) // size - 1)):
        if sect < len(ole.fat) and ole.fat[sect] != 0xFFFFFFFF:
            continue
        for at in range((sect + 1) * size, (sect + 2) * size, 128):
            n, kind = struct.unpack_from("<HB", data, at + 64)
            if kind not in (1, 5) or not 4 <= n <= 64:
                continue
            name = _u16(data[at:at + n - 2])
            c, m = struct.unpack_from("<QQ", data, at + 100)
            if name in STORAGES and times.get("" if name == "Root Entry" else name) != (c, m):
                out.append((name, c, m, at))
    return out


def from_file(path, pw=None):
    """문서의 타임라인. 열기암호 문서는 pw 가 있어야 본문 항목이 포함된다. 원본은 읽기만 한다."""
    import olefile
    with open(path, "rb") as f:
        data = f.read()
    if data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError("타임라인은 .hwp(HWP 5.0) 문서만 지원합니다.")
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        times = E._storage_times(ole)
        orphans = _orphans(data, ole, times)
        streams = {"/".join(e): ole.openstream(e).read() for e in ole.listdir()}
    header = streams.get("FileHeader", b"")
    if pw is not None and len(header) >= 40 and header[36] & 2:
        target = E.HwpTarget(path)
        try:
            if not target.verify(pw, target.verify_params()):
                raise ValueError("암호가 맞지 않습니다.")
            streams = dict(target.decrypted_streams(pw))
        finally:
            target.ole.close()
    rep = build(streams, times, orphans)
    rep.update(file=os.path.basename(path), sha256=hashlib.sha256(data).hexdigest())
    return rep


def write_csv(rep, out_path):
    rows = [HEADER] + [[e[k] for k in ("time", "source", "event", "level", "raw", "note")] for e in rep["events"]]
    rows += [["", "점검", n, "", "", ""] for n in rep["notes"]]
    rows.append(["", "파일", "이름: " + _clean(rep["file"]), "", "SHA-256: " + rep["sha256"], ""])
    with open(out_path, "w", encoding="utf-8-sig", newline="") as f:
        csv.writer(f).writerows(rows)
