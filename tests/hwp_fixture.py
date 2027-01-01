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


def summary(created=0, modified=0, author="홍길동"):
    """[MS-OLEPS] 속성 집합. 항목 구성은 박세율(2021) 표 2 를 따른다."""
    props = []
    for pid, value in ((2, "인사 발령"), (4, author), (20, "2024년 3월 14일 목요일 오전 8:51:50"),
                       (8, "gildong79"), (9, "10, 0, 0, 9044 WIN32LEWindows_7")):
        text = (value + "\0").encode("utf-16-le")
        props.append((pid, struct.pack("<II", 0x1F, len(value) + 1) + text + b"\0" * (-len(text) % 4)))
    props += [(pid, struct.pack("<IQ", 0x40, ft)) for pid, ft in ((12, created), (13, modified), (11, 0))]
    off, table, body = 8 + 8 * len(props), b"", b""
    for pid, raw in props:
        table += struct.pack("<II", pid, off + len(body))
        body += raw
    section = struct.pack("<II", off + len(body), len(props)) + table + body
    return struct.pack("<HHI16sI16sI", 0xFFFE, 0, 0x00020A00, b"\0" * 16, 1, b"\0" * 16, 48) + section


def linkdoc(path):
    """_LinkDoc: 논문 11쪽 덤프처럼 드라이브 문자가 0 으로 지워진 임시파일 경로."""
    return ("\0" + path[1:] + "\0\0").encode("utf-16-le").ljust(524, b"\0")


def encrypted_hwp(path, pw, linkdoc_path=None, times=None, **summary_kw):
    """모바일(DES) 방식 열기암호가 걸린 .hwp. times={저장소이름: (생성, 수정)}."""
    def enc(raw):
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = c.compress(raw) + c.flush()
        z += b"\0" * (-len(z) % 8)
        return DES.new(bytes(E._hwp_mobile_key(pw)), DES.MODE_ECB).encrypt(z) + TRAILER

    header = bytearray(256)
    header[:17] = b"HWP Document File"
    struct.pack_into("<II", header, 32, 0x05010001, 0x3)
    docinfo = b"".join(struct.pack("<I", tag | (200 << 20)) + os.urandom(200) for tag in (0x10, 0x11, 0x12))
    streams = [("FileHeader", bytes(header)), ("DocInfo", enc(docinfo)),
               ("BodyText/Section0", enc(docinfo)), ("\x05HwpSummaryInformation", summary(**summary_kw))]
    if linkdoc_path:
        streams.append(("DocOptions/_LinkDoc", linkdoc(linkdoc_path)))
    write_ole(streams, path)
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
