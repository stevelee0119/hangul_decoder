"""테스트용 합성 .hwp 생성기. 실제 문서가 아니라 구조만 흉내 낸 파일을 만든다."""
import os
import struct
import sys
import zlib
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from Crypto.Cipher import DES  # noqa: E402

import hwp_recover as E  # noqa: E402
from ole_writer import write_ole  # noqa: E402

KST = timezone(timedelta(hours=9))
TRAILER = b"\0" * 8 + bytes.fromhex("38a4ce59") + b"\0" * 4


def filetime(*ymdhms):
    """한국시간 → FILETIME(UTC, 100ns)."""
    delta = datetime(*ymdhms, tzinfo=KST) - datetime(1601, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10**7


def summary(created=0, modified=0, author="홍길동", printed=0):
    """[MS-OLEPS] 속성 집합. 항목 구성은 박세율(2021) 표 2 를 따른다."""
    props = []
    for pid, value in ((2, "인사 발령"), (4, author), (20, "2024년 3월 14일 목요일 오전 8:51:50"),
                       (8, "gildong79"), (9, "10, 0, 0, 9044 WIN32LEWindows_7")):
        text = (value + "\0").encode("utf-16-le")
        props.append((pid, struct.pack("<II", 0x1F, len(value) + 1) + text + b"\0" * (-len(text) % 4)))
    props += [(pid, struct.pack("<IQ", 0x40, ft)) for pid, ft in ((12, created), (13, modified), (11, printed))]
    off, table, body = 8 + 8 * len(props), b"", b""
    for pid, raw in props:
        table += struct.pack("<II", pid, off + len(body))
        body += raw
    section = struct.pack("<II", off + len(body), len(props)) + table + body
    return struct.pack("<HHI16sI16sI", 0xFFFE, 0, 0x00020A00, b"\0" * 16, 1, b"\0" * 16, 48) + section


def linkdoc(path):
    """_LinkDoc: 논문 11쪽 덤프처럼 드라이브 문자가 0 으로 지워진 임시파일 경로."""
    return ("\0" + path[1:] + "\0\0").encode("utf-16-le").ljust(524, b"\0")


def record(tag, data):
    """HWP 레코드(헤더 4바이트: 태그 10비트·레벨 10비트·크기 12비트)."""
    if len(data) < 0xFFF:
        return struct.pack("<I", tag | (len(data) << 20)) + data
    return struct.pack("<II", tag | (0xFFF << 20), len(data)) + data


def para(instance_id):
    """문단 헤더(66): 고유번호는 offset 18."""
    return record(66, struct.pack("<IIHBBHHHIH", 1, 0, 0, 0, 0, 1, 0, 1, instance_id, 0))


def shape(ctrl, instance_id):
    """개체 공통 속성 컨트롤(71, 'gso '·'tbl '·'eqed'): 고유번호는 offset 36."""
    return record(71, ctrl[::-1] + b"\0" * 32 + struct.pack("<IIH", instance_id, 0, 0))


def field(ctrl, command, instance_id):
    """필드 컨트롤(71, '%...'): 속성 4 + 기타 1 + 길이 2 + 명령 + 고유번호."""
    return record(71, ctrl[::-1] + b"\0" * 5 + struct.pack("<H", len(command))
                  + command.encode("utf-16-le") + struct.pack("<I", instance_id))


def reviewer(name):
    return record(97, struct.pack("<I", len(name)) + name.encode("utf-16-le") + b"\1\0\0\0" + b"\0" * 4)


def encrypted_hwp(path, pw, linkdoc_path=None, times=None, docinfo_extra=b"", section=None, extra=(), **summary_kw):
    """열기암호가 걸린 .hwp(모바일 DES). pw=None 이면 암호 없는 압축 문서.
    times={저장소이름: (생성, 수정)}, extra=[(경로, 내용)] 은 그대로 추가한다."""
    def enc(raw):
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = c.compress(raw) + c.flush()
        if pw is None:
            return z
        z += b"\0" * (-len(z) % 8)
        return DES.new(bytes(E._hwp_mobile_key(pw)), DES.MODE_ECB).encrypt(z) + TRAILER

    header = bytearray(256)
    header[:17] = b"HWP Document File"
    struct.pack_into("<II", header, 32, 0x05010001, 0x1 if pw is None else 0x3)
    docinfo = b"".join(struct.pack("<I", tag | (200 << 20)) + os.urandom(200) for tag in (0x10, 0x11, 0x12)) + docinfo_extra
    streams = [("FileHeader", bytes(header)), ("DocInfo", enc(docinfo)),
               ("BodyText/Section0", enc(section or docinfo)), ("\x05HwpSummaryInformation", summary(**summary_kw))]
    if linkdoc_path:
        streams.append(("DocOptions/_LinkDoc", linkdoc(linkdoc_path)))
    write_ole(streams + list(extra), path)
    stamp(path, times or {})
    return docinfo


def stamp(path, times):
    """write_ole 에 의존하지 않고 디렉터리 엔트리에 시각을 직접 써넣는다."""
    with open(path, "rb") as f:
        b = bytearray(f.read())
    for name, (created, modified) in times.items():
        key = name.encode("utf-16-le").ljust(64, b"\0")
        at = b.index(key)
        assert at % 128 == 0
        struct.pack_into("<QQ", b, at + 100, created, modified)
    with open(path, "wb") as f:
        f.write(b)
