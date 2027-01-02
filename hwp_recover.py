#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HWP / HWPX 문서 열기암호(open password) 복구 도구
=================================================

본인이 만들었거나 열람 권한이 있는 문서의 '잊어버린 열기암호'를 복구하기 위한 도구입니다.
타인의 문서를 무단으로 열람하는 용도가 아닙니다.

현재 지원 범위
--------------
  * HWPX (.hwpx)     : ODF 표준 암호화 (SHA-256 -> PBKDF2-HMAC-SHA1 -> AES-256-CBC)
  * PC HWP (.hwp)    : EncryptVersion 4 — junorouse SHA-1 KDF + AES-128 1비트 CFB
  * 모바일 HWP (.hwp): EncryptVersion 0 — 커스텀 KDF + DES-ECB

공격 모드
---------
  --auto   자동 탐색 (문서 정보 힌트·고확률·한글 사전·날짜·숫자·무차별)
  --words  후보 단어 패턴 탐색 (두벌식 한글 변환·연도·생일·숫자·특수 조합)
  --dict   사전 공격 (단어 목록 파일)
  --rules  사전 단어 변형 규칙 적용 (접미사/대소문자/리트)
  --mask   마스크 공격 (?l 소문자 ?u 대문자 ?d 숫자 ?s 특수 ?a 전체)
  --brute  무차별 공격 (문자셋 + 길이 범위)
  --try    후보 암호 직접 지정 (쉼표 구분, 항상 최우선 시도)

사용 예
-------
  python hwp_recover.py secret.hwp --auto --out recovered.hwp
  python hwp_recover.py secret.hwp --words "홍길동,인사과,2024"
  python hwp_recover.py secret.hwpx --mask "?d?d?d?d?d?d"
  python hwp_recover.py secret.hwpx --try "test1234,qjqan" --out recovered.hwpx

의존성: Python 3.8+
  - cryptography / pycryptodome (AES, 모바일 DES)
  - olefile (.hwp OLE2 읽기)
"""

import argparse
import base64
import hashlib
import itertools
import os
import re
import sys
import time
import zipfile
import zlib
import xml.etree.ElementTree as ET
from multiprocessing import Pool, cpu_count

# --------------------------------------------------------------------------
# AES 백엔드 (cryptography -> pycryptodome 순으로 자동 선택)
# --------------------------------------------------------------------------
_AES_BACKEND = None
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend

    def aes_cbc_decrypt(key, iv, data):
        d = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
        return d.update(data) + d.finalize()

    _AES_BACKEND = "cryptography"
except Exception:
    try:
        from Crypto.Cipher import AES  # pycryptodome

        def aes_cbc_decrypt(key, iv, data):
            return AES.new(key, AES.MODE_CBC, iv).decrypt(data)

        _AES_BACKEND = "pycryptodome"
    except Exception:
        def aes_cbc_decrypt(key, iv, data):  # noqa
            raise RuntimeError(
                "AES 라이브러리가 없습니다. 'pip install cryptography' 또는 "
                "'pip install pycryptodome' 후 다시 실행하세요."
            )


# --------------------------------------------------------------------------
# HWP EncryptVersion 4 (한글 7.0+/PC) — 1-bit CFB (AES-128) 복호화
# --------------------------------------------------------------------------
def _ecb_encryptor(key):
    """16바이트 블록을 ECB로 암호화하는 함수 반환 (백엔드 무관)."""
    if _AES_BACKEND == "cryptography":
        enc = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend()).encryptor()
        return enc.update
    elif _AES_BACKEND == "pycryptodome":
        c = AES.new(key, AES.MODE_ECB)
        return c.encrypt
    raise RuntimeError("AES 라이브러리가 없습니다 (cryptography/pycryptodome 필요).")


def _hwp_derive_key(password):
    # junorouse 비밀번호는 UTF-8 바이트로 유도한다. 참조 구현 rhwp(MIT)·kordoc(출처
    # volexity/hwp-extract BSD-3)이 동일하게 UTF-8 을 사용한다. ASCII(두벌식 한영타)는
    # UTF-8==ASCII 라 무영향이고, 한글 등 >U+00FF 도 UTF-8 로 일관 처리된다.
    pw = password.encode("utf-8")
    buf = bytearray(160)
    for i in range(len(pw)):
        if i * 2 + 1 >= 160:
            break
        prev = pw[i - 1] if i else 0xEC
        buf[i * 2] = ((2 * prev) | (prev >> 7)) & 0xFF
        buf[i * 2 + 1] = pw[i]
    return hashlib.sha1(bytes(b for b in buf if b != 0)).digest()[:16]


def _hwp_shift(reg, fb):
    for k in range(15):
        reg[k] = ((reg[k] << 1) & 0xFF) | (reg[k + 1] >> 7)
    reg[15] = ((reg[15] << 1) & 0xFF) | (fb & 1)


def _hwp_cfb_decrypt(key, data):
    out = bytearray(len(data))
    reg = bytearray(16)
    enc = _ecb_encryptor(key)
    for off in range(0, len(data), 16):
        blk = data[off:off + 16]
        inp = bytearray(16)
        inp[:len(blk)] = blk
        for i in range(128):
            o = enc(bytes(reg))
            msb = o[0]
            bi = i >> 3
            bp = i & 7
            fb = (inp[bi] >> (7 - bp)) & 1
            _hwp_shift(reg, fb)
            inp[bi] ^= (msb & 0x80) >> bp
        out[off:off + len(blk)] = inp[:len(blk)]
    return bytes(out)


# --------------------------------------------------------------------------
# HWP 모바일(한컴오피스/한컴독스) 열기암호 — 표준 DES-ECB + 커스텀 KDF
#   (libhnccommon.so HEN_Create mode 1/2 역설계)
# --------------------------------------------------------------------------
def _hwp_mobile_key(password):
    """비번 → 8바이트 DES 키.
    1) UTF-16LE 바이트를 7바이트 버퍼로 압축: buf[i%7] = rol8(buf[i%7]^byte, 1)
    2) 56비트 비트-스프레드(바이트당 상위 7비트, parity 위치 건너뜀) → 8바이트 키
    """
    pwb = password.encode("utf-16-le")
    buf = bytearray(8)
    for i, b in enumerate(pwb):
        idx = i % 7
        v = buf[idx] ^ b
        buf[idx] = ((v << 1) | (v >> 7)) & 0xFF
    dest = bytearray(8)
    w11 = 0
    for w8 in range(56):
        bit = (buf[w8 >> 3] >> (7 - (w8 & 7))) & 1
        if (w11 & 7) == 7:
            w11 += 1
        if bit:
            dest[w11 >> 3] |= (0x80 >> (w11 & 7))
        w11 += 1
    return bytes(dest)


_DES_BACKEND = None
try:
    from Crypto.Cipher import DES as _PyDES  # pycryptodome

    def _des_ecb_decrypt(key, data):
        return _PyDES.new(key, _PyDES.MODE_ECB).decrypt(data)

    _DES_BACKEND = "pycryptodome"
except Exception:
    try:
        # cryptography: 단일 DES는 TripleDES에 8바이트 키를 주면 동일(K1=K2=K3)
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES as _TDES

        def _des_ecb_decrypt(key, data):
            d = Cipher(_TDES(key), modes.ECB(), backend=default_backend()).decryptor()
            return d.update(data) + d.finalize()

        _DES_BACKEND = "cryptography-3des"
    except Exception:
        def _des_ecb_decrypt(key, data):  # noqa
            raise RuntimeError(
                "DES 라이브러리가 없습니다. 'pip install pycryptodome' 후 다시 실행하세요."
            )


def _hwp_mobile_decrypt(key, stream):
    """모바일 스트림 복호화: 뒤 16바이트(트레일러) 제외, 8의 배수로 DES-ECB."""
    payload = stream[:-16] if len(stream) > 16 else stream
    payload = payload[:len(payload) // 8 * 8]
    return _des_ecb_decrypt(key, payload)


# ==========================================================================
# HWPX (ODF 암호화) 대상
# ==========================================================================
_ODF_NS = {"odf": "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"}


class HwpxTarget:
    """HWPX 파일의 열기암호 검증 + 복호화."""

    format_name = "HWPX"

    def __init__(self, path):
        self.path = path
        self.zf = zipfile.ZipFile(path)
        try:
            self._parse_manifest()
        except Exception:
            self.zf.close()
            raise

    def close(self):
        if getattr(self, "zf", None) is not None:
            self.zf.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _parse_manifest(self):
        try:
            root = ET.fromstring(self.zf.read("META-INF/manifest.xml"))
        except KeyError:
            raise ValueError("manifest.xml이 없습니다. 올바른 HWPX 파일이 아닙니다.")
        self.entries = {}
        for fe in root.findall("odf:file-entry", _ODF_NS):
            ed = fe.find("odf:encryption-data", _ODF_NS)
            if ed is None:
                continue
            alg = ed.find("odf:algorithm", _ODF_NS)
            kd = ed.find("odf:key-derivation", _ODF_NS)
            self.entries[fe.get("full-path")] = {
                "checksum": base64.b64decode(ed.get("checksum")),
                "iv": base64.b64decode(alg.get("initialisation-vector")),
                "salt": base64.b64decode(kd.get("salt")),
                "it": int(kd.get("iteration-count")),
                "ks": int(kd.get("key-size")),
            }
        if not self.entries:
            raise ValueError("이 HWPX에는 열기암호가 설정되어 있지 않습니다.")
        # 검증은 가장 작은 암호화 항목으로 (가장 빠름)
        self.vt = min(self.entries, key=lambda k: self.zf.getinfo(k).file_size)

    def verify_params(self):
        """워커 프로세스로 넘길 최소 검증 파라미터."""
        e = self.entries[self.vt]
        return {
            "ct": self.zf.read(self.vt),
            "salt": e["salt"],
            "iv": e["iv"],
            "it": e["it"],
            "ks": e["ks"],
            "checksum": e["checksum"],
        }

    @staticmethod
    def verify(pw, p):
        """후보 암호 pw 가 맞으면 True. p = verify_params() 결과."""
        start = hashlib.sha256(pw.encode("utf-8")).digest()
        dk = hashlib.pbkdf2_hmac("sha1", start, p["salt"], p["it"], p["ks"])
        try:
            pt = aes_cbc_decrypt(dk, p["iv"], p["ct"])
            inf = zlib.decompressobj(-15).decompress(pt)
        except Exception:
            return False
        return hashlib.sha256(inf[:1024]).digest() == p["checksum"]

    def decrypt_to(self, pw, out_path):
        """찾은 암호로 전체 복호화 -> 암호 없는 HWPX 작성."""
        ET.register_namespace("manifest", _ODF_NS["odf"])
        root = ET.fromstring(self.zf.read("META-INF/manifest.xml"))

        def decrypt_entry(name):
            e = self.entries[name]
            start = hashlib.sha256(pw.encode("utf-8")).digest()
            dk = hashlib.pbkdf2_hmac("sha1", start, e["salt"], e["it"], e["ks"])
            pt = aes_cbc_decrypt(dk, e["iv"], self.zf.read(name))
            return zlib.decompressobj(-15).decompress(pt)

        # manifest에서 encryption-data 제거
        for fe in root.findall("odf:file-entry", _ODF_NS):
            ed = fe.find("odf:encryption-data", _ODF_NS)
            if ed is not None:
                fe.remove(ed)
        new_manifest = ET.tostring(root, encoding="UTF-8", xml_declaration=True)

        infos = self.zf.infolist()
        ordered = [zi for zi in infos if zi.filename == "mimetype"] + [zi for zi in infos if zi.filename != "mimetype"]
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zo:
            for zi in ordered:
                n = zi.filename
                if n == "META-INF/manifest.xml":
                    data = new_manifest
                elif n in self.entries:
                    data = decrypt_entry(n)
                else:
                    data = self.zf.read(n)
                if n == "mimetype":
                    zo.writestr(zipfile.ZipInfo("mimetype"), data, zipfile.ZIP_STORED)
                else:
                    zo.writestr(n, data)


# ==========================================================================
# HWP (OLE/CFB) 대상 — PC junorouse (EncryptVersion 4) + 모바일 DES (0)
# ==========================================================================
class HwpTarget:
    """HWP(바이너리) 열기암호 복구.
    PC 한글(EncryptVersion 4): junorouse 1-bit CFB(AES-128)
    모바일(한컴오피스/한컴독스, EncryptVersion 0): DES-ECB + 커스텀 KDF
    """

    format_name = "HWP"

    def __init__(self, path):
        import struct
        try:
            import olefile
        except ImportError:
            raise RuntimeError("olefile 이 필요합니다: pip install olefile")
        self.path = path
        self.ole = olefile.OleFileIO(path)
        try:
            names = ["/".join(s) for s in self.ole.listdir()]
            fh = self.ole.openstream("FileHeader").read()
            flags = struct.unpack("<I", fh[36:40])[0]
            enc_version = struct.unpack("<I", fh[44:48])[0]
            if not ((flags >> 1) & 1):
                raise ValueError("이 .hwp에는 열기암호가 설정되어 있지 않습니다.")
            if (flags >> 2) & 1:
                raise ValueError("배포용 문서(인쇄/편집 제한)입니다 — 열기암호가 아니라 다른 처리 대상입니다.")
            if "DocInfo" not in names:
                raise ValueError("DocInfo 스트림이 없습니다 (손상되었거나 지원하지 않는 형식).")
            # 방식 판별: EncryptVersion 4 = PC junorouse, 0 = 모바일 DES.
            # 1/2/3 = 구형(한글 2.5~3.0) 방식으로 본 도구가 지원하지 않음 → 명확히 안내.
            # 0 = 모바일 DES, 4 = PC junorouse. 그 외는 모두 미지원(구형/미래 버전 오분류 방지).
            if enc_version not in (0, 4):
                raise ValueError(
                    "지원하지 않는 암호화 방식입니다(EncryptVersion %d). 0(모바일)·4(PC)만 지원합니다."
                    % enc_version)
            self.scheme = "junorouse" if enc_version == 4 else "mobile_des"
            self.format_name = "HWP(PC)" if self.scheme == "junorouse" else "HWP(모바일)"
            self.vt = "DocInfo"
            self._di = self.ole.openstream("DocInfo").read()
            if len(self._di) < 128:
                for n in names:
                    if n.startswith("BodyText/"):
                        self.vt = n
                        self._di = self.ole.openstream(n).read()
                        break
        except Exception:
            self.ole.close()
            raise

    def close(self):
        if getattr(self, "ole", None) is not None:
            self.ole.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    _MAGIC = bytes.fromhex("38a4ce59")

    def verify_params(self):
        is_doc = self.vt == "DocInfo"
        payload = self._di
        if len(payload) > 16 and payload[-8:-4] == self._MAGIC:
            payload = payload[:-16]
        align = 16 if self.scheme == "junorouse" else 8
        # ctfull(2차 확정용)은 전체 보존해야 한다. junorouse(CFB)는 부분 마지막 블록을
        # 처리하므로, 16배수로 자르면 비정렬 deflate 의 끝 1~15바이트가 유실돼 records_ok
        # (pos==n)가 실패 → 정답 탈락. 고속 선별용 ct 만 블록 경계로 자른다.
        if self.scheme == "junorouse":
            ctfull = payload
            fast_cap = 128   # 8블록이면 head_ok(첫 레코드) 확인에 충분 → 생존자 비용 절반
        else:
            ctfull = payload[:len(payload) // align * align]  # DES 는 8배수 필요
            fast_cap = 256
        fast_n = min(len(ctfull), fast_cap) // align * align
        return {"scheme": self.scheme, "is_doc": is_doc,
                "ct": ctfull[:fast_n], "ctfull": ctfull}

    @staticmethod
    def _decrypt(pw, scheme, ct):
        if scheme == "junorouse":
            return _hwp_cfb_decrypt(_hwp_derive_key(pw), ct)
        return _des_ecb_decrypt(_hwp_mobile_key(pw), ct)

    @staticmethod
    def _juno_screen_fail(pw, ct):
        """junorouse 저가 선별: 첫 블록만 복호해 deflate 헤더(BTYPE 0/1/2)로 조기 탈락.
        C/WASM/JS 에만 있던 최적화를 순수 파이썬 경로에도 적용(탈락 후보의 복호를 1/8 블록으로).
        확정 탈락이면 True, 통과 가능성이 있으면 False. (거짓음성 0 으로 검증된 필터)"""
        if len(ct) < 16:
            return False
        blk = _hwp_cfb_decrypt(_hwp_derive_key(pw), ct[:16])
        b0 = blk[0]
        bt = (b0 >> 1) & 3
        if bt == 1:
            return False
        if bt == 2:
            return ((b0 >> 3) & 0x1f) > 29
        if bt == 0:
            return not ((b0 >> 3) == 0 and (blk[1] ^ blk[3]) == 0xff and (blk[2] ^ blk[4]) == 0xff)
        return True  # BTYPE 3(예약) → 탈락

    @staticmethod
    def _head_ok(inf):
        # DocInfo 첫 레코드는 반드시 HWPTAG_DOCUMENT_PROPERTIES(0x10)/level 0
        import struct
        if len(inf) < 4:
            return False
        h = struct.unpack("<I", inf[:4])[0]
        return (h & 0x3FF) == 0x10 and ((h >> 10) & 0x3FF) == 0

    @staticmethod
    def _records_ok(inf, first_tag=0x10):
        # 레코드를 끝까지 깨끗이 소비하는지 확인 (오탐 제거)
        import struct
        n = len(inf)
        if n < 4:
            return False
        h0 = struct.unpack("<I", inf[:4])[0]
        if first_tag is not None and ((h0 & 0x3FF) != first_tag or ((h0 >> 10) & 0x3FF) != 0):
            return False
        pos = 0
        cnt = 0
        while pos + 4 <= n:
            h = struct.unpack("<I", inf[pos:pos + 4])[0]
            sz = (h >> 20) & 0xFFF
            pos += 4
            if sz == 0xFFF:  # 확장 크기
                if pos + 4 > n:
                    return False
                sz = struct.unpack("<I", inf[pos:pos + 4])[0]
                pos += 4
            pos += sz
            cnt += 1
            if cnt > 20000:
                return False
        return cnt >= 2 and pos == n

    @staticmethod
    def verify(pw, p):
        # 0차(초저가): junorouse 는 첫 블록 deflate 헤더 선별로 대다수를 조기 탈락(순수 파이썬 경로 가속)
        if p.get("scheme") == "junorouse" and p.get("ct") and HwpTarget._juno_screen_fail(pw, p["ct"]):
            return False
        # 1차(빠름): 앞부분 복호화 → DocInfo 첫 레코드 0x10/level0 확인
        if p["ct"]:
            try:
                inf = zlib.decompressobj(-15).decompress(HwpTarget._decrypt(pw, p["scheme"], p["ct"]))
            except Exception:
                return False
            if p.get("is_doc", True) and not HwpTarget._head_ok(inf):
                return False
        # 2차(확정): 전체 레코드 워크 — 오탐 제거
        try:
            full = zlib.decompressobj(-15).decompress(HwpTarget._decrypt(pw, p["scheme"], p["ctfull"]))
        except Exception:
            return False
        return HwpTarget._records_ok(full, first_tag=0x10 if p.get("is_doc", True) else None)

    def decrypt_to(self, pw, out_path):
        """암호를 제거한 .hwp 생성(OLE 재작성)."""
        _here = os.path.dirname(os.path.abspath(__file__))
        if _here not in sys.path:
            sys.path.insert(0, _here)
        from ole_writer import write_ole

        # 저장소 생성·수정 시각은 편집 이력 단서이므로 원본 값을 그대로 옮긴다.
        write_ole(self.decrypted_streams(pw), out_path, storage_times=_storage_times(self.ole))

    def decrypted_streams(self, pw):
        """암호화 스트림(끝 16B 트레일러에 38a4ce59)을 복호화·압축해제하고
        FileHeader 의 압축/암호 플래그를 해제한 [(경로, 내용)]."""
        import struct
        if self.scheme == "junorouse":
            key = _hwp_derive_key(pw)
            align = 16
            dec_fn = lambda d: _hwp_cfb_decrypt(key, d)
        else:
            key = _hwp_mobile_key(pw)
            align = 8
            dec_fn = lambda d: _des_ecb_decrypt(key, d)

        new_streams = []
        for ent in self.ole.listdir(streams=True, storages=False):
            path = "/".join(ent)
            data = self.ole.openstream(ent).read()
            encrypted = len(data) > 16 and data[-8:-4] == self._MAGIC
            if encrypted:
                payload = data[:-16]
                # junorouse(1비트 CFB)는 부분 마지막 블록을 처리하므로 전체를 복호화한다.
                # (16정렬로 자르면 최대 15바이트가 유실됨) DES 만 8의 배수 정렬 필요.
                if self.scheme != "junorouse":
                    payload = payload[:len(payload) // align * align]
                raw = dec_fn(payload)
                try:
                    data = zlib.decompressobj(-15).decompress(raw)
                except Exception:
                    # 압축이 아니면 복호화 결과 그대로
                    data = raw
            elif path == "FileHeader":
                b = bytearray(data)
                flags = struct.unpack("<I", b[36:40])[0]
                flags &= ~0x1  # 압축 해제 (스트림을 평문으로 저장)
                flags &= ~0x2  # 열기암호 해제
                b[36:40] = struct.pack("<I", flags)
                b[44:48] = struct.pack("<I", 0)  # EncryptVersion
                data = bytes(b)
            new_streams.append((path, data))
        return new_streams


def _storage_times(ole):
    """{저장소 경로: (생성, 수정) FILETIME}. 루트는 ''."""
    times = {}

    def walk(entry, path):
        times[path] = (entry.createTime, entry.modifyTime)
        for kid in entry.kids:
            if kid.entry_type == 1:  # storage
                walk(kid, (path + "/" if path else "") + kid.name)

    walk(ole.root, "")
    return times


# ==========================================================================
# 대상 자동 판별
# ==========================================================================
def open_target(path):
    with open(path, "rb") as f:
        head = f.read(8)
    if head[:4] == b"PK\x03\x04":
        return HwpxTarget(path)
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":  # OLE/CFB
        return HwpTarget(path)
    # 확장자 보조 판별
    if path.lower().endswith(".hwpx"):
        return HwpxTarget(path)
    if path.lower().endswith(".hwp"):
        return HwpTarget(path)
    raise ValueError("HWP/HWPX 파일로 인식되지 않습니다.")


# ==========================================================================
# 후보 암호 생성기 (공격 모드)
# ==========================================================================
_CHARSETS = {
    "l": "abcdefghijklmnopqrstuvwxyz",
    "u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "d": "0123456789",
    "s": "!@#$%^&*()-_=+[]{};:,.?",
}
_MASK_TOKENS = {
    "?l": _CHARSETS["l"],
    "?u": _CHARSETS["u"],
    "?d": _CHARSETS["d"],
    "?s": _CHARSETS["s"],
    "?a": _CHARSETS["l"] + _CHARSETS["u"] + _CHARSETS["d"] + _CHARSETS["s"],
}

# 사전 변형 규칙에서 쓰는 접미사/접두사
_RULE_SUFFIXES = [
    "", "1", "12", "123", "1234", "12345", "!", "@", "#", "00", "01", "007",
    "2023", "2024", "2025", "2026", "2027", "!@#", "1!", "123!",
]


def gen_try(values):
    for v in values.split(","):
        v = v.strip()
        if v:
            yield v


def gen_dict(path, rules=False):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.rstrip("\r\n")
            if not w:
                continue
            if not rules:
                yield w
                continue
            seen = set()
            variants = [w, w.lower(), w.upper(), w.capitalize()]
            # 리트 변형
            leet = w.translate(str.maketrans("aeiostAEIOST", "431057431057"))
            if leet != w:
                variants.append(leet)
            for base in variants:
                for suf in _RULE_SUFFIXES:
                    cand = base + suf
                    if cand not in seen:
                        seen.add(cand)
                        yield cand


def _expand_mask(mask):
    """'?d?d?l' -> [charset, charset, charset]"""
    pools = []
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask) and ("?" + mask[i + 1]) in _MASK_TOKENS:
            pools.append(_MASK_TOKENS["?" + mask[i + 1]])
            i += 2
        else:
            pools.append(mask[i])  # 리터럴 문자
            i += 1
    return pools


def gen_mask(mask):
    pools = _expand_mask(mask)
    for combo in itertools.product(*pools):
        yield "".join(combo)


def gen_brute(charset_spec, lo, hi):
    chars = "".join(_CHARSETS[c] for c in charset_spec if c in _CHARSETS)
    if not chars:
        chars = charset_spec  # 사용자가 직접 문자 나열한 경우
    for length in range(lo, hi + 1):
        for combo in itertools.product(chars, repeat=length):
            yield "".join(combo)


# ---- 후보 단어 + 비밀번호 패턴 엔진 ----
_PSPEC = "!@#.*~$&"
_PLIGHT = ["", "!", "@", "#", ".", "1", "2", "3", "123", "1234", "12", "00", "01",
           "007", "!@#", "2023", "2024", "2025", "2026", "2027", "!!"]

# 특수문자 1~2개 조합 (예: wjsqkf!, dkssud!@) — 한국에서 흔한 "단어+특수" 패턴
_SPEC_SET = "!@#$%^&*~."
_SPEC_SINGLE = [c for c in _SPEC_SET]                         # 10
_SPEC_PAIRS = [a + b for a in _SPEC_SET for b in _SPEC_SET]   # 100
_SPEC_COMBOS = _SPEC_SINGLE + _SPEC_PAIRS                     # 110


# 두벌식 한글 자판 → 영문(QWERTY) 매핑: 한글을 영문 모드로 쳤을 때 나오는 알파벳
#   예) '전발' -> 'wjsqkf'  (한국에서 매우 흔한 비밀번호 패턴)
_KO_CHO = ["r", "R", "s", "e", "E", "f", "a", "q", "Q", "t", "T", "d",
           "w", "W", "c", "z", "x", "v", "g"]
_KO_JUNG = ["k", "o", "i", "O", "j", "p", "u", "P", "h", "hk", "ho", "hl",
            "y", "n", "nj", "np", "nl", "b", "m", "ml", "l"]
_KO_JONG = ["", "r", "R", "rt", "s", "sw", "sg", "e", "f", "fr", "fa", "fq",
            "ft", "fx", "fv", "fg", "a", "q", "qt", "t", "T", "d", "w", "c",
            "z", "x", "v", "g"]


# 호환 자모(U+3131~U+3163) 단독 표기 → 키 (ㄱ=r, ㅏ=k, ㄳ=rt, ㅘ=hk …)
_KO_COMPAT = ("r R rt s sw sg e E f fr fa fq ft fx fv fg a q Q qt t T d w W c z x v g "
              "k o i O j p u P h hk ho hl y n nj np nl b m ml l").split()


def _hangul_to_qwerty(s):
    """문자열 안의 한글(음절+낱자모)을 두벌식 영문 키스트로크로 변환 (그 외는 그대로).
    macOS 등에서 유입되는 조합형(NFD) 한글을 완성형(NFC)으로 정규화한 뒤 처리한다."""
    import unicodedata
    s = unicodedata.normalize("NFC", s)
    out = []
    for ch in s:
        o = ord(ch)
        if 0xAC00 <= o <= 0xD7A3:          # 완성형 음절
            idx = o - 0xAC00
            out.append(_KO_CHO[idx // 28 // 21] + _KO_JUNG[(idx // 28) % 21] + _KO_JONG[idx % 28])
        elif 0x3131 <= o <= 0x3163:        # 호환 자모(낱자모)
            out.append(_KO_COMPAT[o - 0x3131])
        else:
            out.append(ch)
    return "".join(out)


def _has_hangul(s):
    import unicodedata
    s = unicodedata.normalize("NFC", s)
    return any(0xAC00 <= ord(c) <= 0xD7A3 or 0x3131 <= ord(c) <= 0x3163 for c in s)


_ORG_SUF = ["위원회", "연구원", "사업소", "지원단", "본부", "지부", "학교", "대학", "센터",
            "부", "처", "청", "과", "국", "실", "원", "팀", "소", "관", "단"]


def _org_abbrevs(tok):
    """부서·기관명 2글자 약어: 조직 접미사를 뗀 뒤 ①앞 2글자 ②두 단어 머리글자(1·3번째).
    접미사가 있는 한글 토큰에만 적용 → 사람 이름엔 약어가 생기지 않는다.
    예: 기획재정부→[기획,기재], 정보통신과→[정보,정통], 국세청→[국세]."""
    import re
    if not re.match(r"^[가-힣]{3,}$", tok):
        return []
    stem = tok
    for s in _ORG_SUF:
        if len(tok) > len(s) and tok.endswith(s):
            stem = tok[:len(tok) - len(s)]; break
    if stem == tok:
        return []
    r = []
    if len(stem) >= 2 and stem[:2] not in r:
        r.append(stem[:2])
    if len(stem) >= 3 and (stem[0] + stem[2]) not in r:
        r.append(stem[0] + stem[2])
    return [x for x in r if re.match(r"^[가-힣]{2}$", x)]


def _file_hints(path):
    """파일명에서 힌트 토큰 추출(이름·부서·사업명·날짜·연도). 예: '260912 징계_홍길동.hwp'."""
    import re
    base = re.sub(r"\.(hwpx?|zip)$", "", os.path.basename(path), flags=re.I)
    out = []
    seen = set()
    def add(t):
        if t and t not in seen:
            seen.add(t); out.append(t)
    for m in re.finditer(r"\d{6,8}", base):
        add(m.group());
        if len(m.group()) == 8:
            add(m.group()[2:])
    for m in re.finditer(r"(?:19|20)\d{2}", base):
        add(m.group())
    for m in re.finditer(r"[가-힣]{2,}", base):
        add(m.group())
        if len(m.group()) == 3:            # 3음절 이름 → 성 제외(이름 2글자)도 후보
            add(m.group()[1:])
        for a in _org_abbrevs(m.group()):  # 기관·부서 2글자 약어
            add(a)
    for m in re.finditer(r"[A-Za-z][A-Za-z0-9]+", base):
        add(m.group())
    return out


def _summary_hints(target):
    """OLE \\x05HwpSummaryInformation 에서 작성자·제목 등 UTF-16LE 문자열 런 추출(best effort)."""
    try:
        ole = getattr(target, "ole", None)
        if ole is None:
            return []
        data = None
        for ent in ole.listdir():
            nm = "/".join(ent)
            if "HwpSummaryInformation" in nm:
                data = ole.openstream(ent).read(); break
        if not data:
            return []
        data = _summary_text(data) + b"\0\0"  # 마지막 문자열 런도 닫히도록
        out, seen, run = [], set(), []
        for i in range(0, len(data) - 1, 2):
            cp = data[i] | (data[i + 1] << 8)
            ok = (0xAC00 <= cp <= 0xD7A3) or (0x30 <= cp <= 0x7A and not (0x3A <= cp <= 0x40))
            if ok:
                run.append(chr(cp))
            else:
                if len(run) >= 2:
                    for t in "".join(run).replace("_", " ").split():
                        if len(t) >= 2 and t not in seen:
                            seen.add(t); out.append(t)
                        if len(t) == 3 and re.match(r"^[가-힣]{3}$", t) and t[1:] not in seen:
                            seen.add(t[1:]); out.append(t[1:])  # 성 제외 이름
                        for a in _org_abbrevs(t):               # 기관·부서 2글자 약어
                            if a not in seen:
                                seen.add(a); out.append(a)
                run = []
        return out[:20]
    except Exception:
        return []


# 사람을 특정하지 못하는 기본 계정명 — 힌트로 쓰면 탐색만 느려진다.
_GENERIC_USERS = {"user", "users", "admin", "administrator", "owner", "guest", "public",
                  "default", "pc", "사용자"}
# 탐색기 '새로 만들기' 서식·웹한글의 고정 생성일(박세율 2021, 표 7) — 실제 작성일이 아님.
_TEMPLATE_DATES = {"20000927", "20041109", "20041110"}


def _linkdoc_users(data):
    """DocOptions/_LinkDoc 의 미리보기 임시파일 경로에서 윈도우 로그온명을 추출."""
    text = data.decode("utf-16-le", "ignore")
    out = []
    for m in re.finditer(r"\\(?:Users|Documents and Settings|DOCUME~\d)\\([^\\/:*?\"<>|\x00-\x1f]{1,64})\\",
                         text, re.I):
        name = re.sub(r"~\d+$", "", m.group(1)).strip()   # 8.3 단축명 꼬리 제거
        if name.lower() in _GENERIC_USERS:
            continue
        parts = [p for p in re.split(r"[\s._\-]+", name) if p]
        for t in ([name] if not re.search(r"\s", name) else []) + parts:
            out.append(t)
            if re.match(r"^[가-힣]{3}$", t):
                out.append(t[1:])                         # 성 제외 이름
    return [t for t in dict.fromkeys(out) if len(t) >= 2 and t.lower() not in _GENERIC_USERS]


def _summary_props(data):
    """요약정보([MS-OLEPS] 속성 집합) → {속성ID: FILETIME 정수 또는 UTF-16LE 바이트}."""
    import struct
    props = {}
    try:
        sec = struct.unpack_from("<I", data, 44)[0]
        count = struct.unpack_from("<I", data, sec + 4)[0]
        for i in range(min(count, 64)):
            pid, off = struct.unpack_from("<II", data, sec + 8 + 8 * i)
            vtype, size = struct.unpack_from("<II", data, sec + off)
            if vtype == 0x40:    # VT_FILETIME
                props[pid] = struct.unpack_from("<Q", data, sec + off + 4)[0]
            elif vtype == 0x1F:  # VT_LPWSTR
                props[pid] = data[sec + off + 8:sec + off + 8 + 2 * size]
    except struct.error:
        pass  # 잘린·손상된 속성 집합: 읽은 데까지만 사용
    return props


def _summary_text(data):
    """힌트로 쓸 속성(제목·주제·지은이·키워드·설명·마지막 저장한 사람)의 문자열만 모은다.
    프로그램 버전·날짜 문자열은 단어당 수백만 후보를 낭비하므로 제외. 해석 실패 시 전체."""
    props = _summary_props(data)
    texts = [props[p] for p in (2, 3, 4, 5, 6, 8) if isinstance(props.get(p), bytes)]
    return b"\0\0".join(texts) if texts else data


def _summary_dates(data):
    """요약정보의 수정일(13)·생성일(12)을 한국시간 YYYYMMDD 로 추출."""
    from datetime import datetime, timedelta
    props, found = _summary_props(data), {}
    for pid in (13, 12):
        ft = props.get(pid)
        if isinstance(ft, int) and ft < 1 << 58:  # datetime 범위(~9999년) 초과 방지
            day = datetime(1601, 1, 1) + timedelta(microseconds=ft // 10, hours=9)
            if 1990 <= day.year <= 2100:
                found[pid] = day.strftime("%Y%m%d")
    if found.get(12) in _TEMPLATE_DATES:
        del found[12]
    return list(dict.fromkeys(found.values()))


def _doc_meta(target):
    """암호 없이 읽을 수 있는 문서 정보 → (로그온명 목록, 날짜 목록). HWPX 는 빈 목록."""
    ole = getattr(target, "ole", None)
    users, dates = [], []
    if ole is not None:
        try:
            for ent in ole.listdir():
                if ent == ["DocOptions", "_LinkDoc"]:
                    users = _linkdoc_users(ole.openstream(ent).read())
                elif ent == ["\x05HwpSummaryInformation"]:
                    dates = _summary_dates(ole.openstream(ent).read())
        except OSError:
            pass  # 힌트용 스트림이 손상돼도 암호 탐색은 계속한다
    return users, dates


def gen_doc_meta(users, dates):
    """로그온명·문서 날짜 전용 소량 후보(수천 개 이하). 날짜를 일반 단어로 넣으면 단어당
    수백만 후보가 생겨 자동 탐색이 지연되므로 별도 단계로 분리한다."""
    forms = list(dict.fromkeys(f for d in dates for f in (d, d[2:], d[4:], d[:4])))

    def candidates():
        bases = _base_words(users)
        for b in bases:
            for s in _PLIGHT + _SPEC_COMBOS:
                yield b + s
        for f in forms:
            for s in [""] + _SPEC_SINGLE:
                yield f + s
        for b in bases:
            for f in forms:
                yield b + f
                for s in _SPEC_SINGLE:
                    yield b + f + s
                yield f + b

    yield from dict.fromkeys(candidates())


def _cap_variants(w):
    # 첫 글자만 대문자로(내부 쌍자음 대문자 R/E/Q/T/W/O/P 보존) — JS 와 결과 일치.
    # str.capitalize() 는 내부 대문자를 소문자로 바꿔 웹과 후보가 달라지므로 쓰지 않는다.
    cap = (w[:1].upper() + w[1:]) if w else w
    out = [w, w.lower(), w.upper(), cap]
    leet = w.translate(str.maketrans("aeiostAEIOST", "431057431057"))
    if leet != w:
        out.append(leet)
    return out


def _base_words(words):
    seen, out = set(), []
    for w0 in words:
        if not w0:
            continue
        variants = list(_cap_variants(w0))
        # 한글이면 두벌식 영문 변환도 후보에 추가 (예: 전발 -> wjsqkf)
        if _has_hangul(w0):
            variants += _cap_variants(_hangul_to_qwerty(w0))
        for b in variants:
            if b and b not in seen:
                seen.add(b)
                out.append(b)
    return out


# 한글+숫자+특수 혼합 자리 순서 (우선순위대로):
#   1순위) 한글·숫자·특수   2순위) 특수·한글·숫자   3순위) 숫자·한글·특수
_KO_MIX_ORDERS = (("K", "N", "S"), ("S", "K", "N"), ("N", "K", "S"))


def _digits(lo=1, hi=4):
    """1~4자리 숫자열 (자리수별 0-패딩: 1자리 0-9, 2자리 00-99 …)."""
    for L in range(lo, hi + 1):
        for n in range(10 ** L):
            yield "%0*d" % (L, n)


def _ko_mix_bases(words):
    """혼합용 기본형: 한글 입력은 두벌식 영문으로 변환(임의 단어, 규칙 적용), 그대로/첫글자대문자."""
    seen, out = set(), []
    for w0 in words:
        if not w0:
            continue
        q = _hangul_to_qwerty(w0) if _has_hangul(w0) else w0
        for b in (q, (q[:1].upper() + q[1:]) if q else q):  # 쌍자음 대문자 보존(capitalize 금지)
            if b and b not in seen:
                seen.add(b)
                out.append(b)
    return out


def gen_ko_mix(words):
    """한글(≤3자) + 숫자(1~4) + 특수(1~2)를 자리 순서 3종(우선순위대로)으로 조합."""
    KB = _ko_mix_bases(words)
    if not KB:
        return
    for order in _KO_MIX_ORDERS:
        for b in KB:
            for N in _digits(1, 4):
                for S in _SPEC_COMBOS:
                    p = {"K": b, "N": N, "S": S}
                    yield p[order[0]] + p[order[1]] + p[order[2]]


def count_ko_mix(words):
    return (len(_ko_mix_bases(words))
            * sum(10 ** L for L in range(1, 5))   # 11110
            * len(_SPEC_COMBOS)                    # 110
            * len(_KO_MIX_ORDERS))                 # 3


def gen_words(words):
    """후보 단어에 실제 자주 쓰는 비밀번호 패턴을 붙여 조합 (싼 것 → 비싼 것 순)."""
    B = _base_words(words)
    # 1) 단어 + 접미
    for b in B:
        for s in _PLIGHT:
            yield b + s
    # 1b) 단어 + 특수문자 1~2개 (예: wjsqkf!, dkssud!@)
    for b in B:
        for s in _SPEC_COMBOS:
            yield b + s
    # 2) 단어 + 연도(+특수)
    for b in B:
        for y in range(1970, 2028):
            yield b + str(y)
            for s in _PSPEC:
                yield b + str(y) + s
    # 3) 단어 + 월일(MMDD)(+특수)
    for b in B:
        for m in range(1, 13):
            for d in range(1, 32):
                md = "%02d%02d" % (m, d)
                yield b + md
                for s in _PSPEC:
                    yield b + md + s
    # 4) 단어 + 4자리 숫자(+!)
    for b in B:
        for n in range(10000):
            dd = "%04d" % n
            yield b + dd
            yield b + dd + "!"
    # 5) 숫자/연도 + 단어
    for b in B:
        for y in range(1990, 2028):
            yield str(y) + b
        for n in range(10000):
            yield "%04d" % n + b
    # 6) 두 단어 조합
    for a in B:
        for b in B:
            if a != b:
                yield a + b
                yield a + b + "!"
                yield a + b + "1"
                yield a + "." + b
    # 6b) 한글+숫자(1~4)+특수(1~2) 자리3종 — 값싼 연도·월일·4자리보다 뒤(P/C 순)
    yield from gen_ko_mix(words)
    # 7) 단어 + 생년월일(YYMMDD)
    for b in B:
        for y in range(100):
            for m in range(1, 13):
                for d in range(1, 32):
                    yield b + "%02d%02d%02d" % (y, m, d)
    # 8) 단어 + 생년월일(YYYYMMDD)
    for b in B:
        for y in range(1960, 2016):
            for m in range(1, 13):
                for d in range(1, 32):
                    yield b + "%04d%02d%02d" % (y, m, d)
    # 9) 단어 + 6자리 숫자
    for b in B:
        for n in range(1000000):
            yield b + "%06d" % n


def count_words(words):
    nb = len(_base_words(words)) or 1
    per = (len(_PLIGHT)
           + len(_SPEC_COMBOS)
           + 58 * (1 + len(_PSPEC))
           + 12 * 31 * (1 + len(_PSPEC))
           + 10000 * 2
           + (38 + 10000)
           + nb * 4
           + 100 * 12 * 31
           + 56 * 12 * 31
           + 1000000)
    return nb * per + count_ko_mix(words)


# ---- 자동 모드 (옵션 없이: 흔한 암호 → 날짜 → 숫자 → 영문) ----
_COMMON = [
    "1234", "12345", "123456", "1234567", "12345678", "123456789", "1234567890",
    "0000", "00000000", "1111", "11111111", "123123", "112233", "121212", "102030",
    "000000", "111111", "999999", "654321", "password", "Password", "password1",
    "password!", "passw0rd", "p@ssw0rd", "admin", "admin123", "admin1234", "root",
    "guest", "user", "test", "test123", "test1234", "Test1234", "qwerty", "qwerty123",
    "qwertyuiop", "asdf", "asdf1234", "asdf1234!", "zxcvbnm", "1q2w3e", "1q2w3e4r",
    "1q2w3e4r5t", "qazwsx", "1qaz2wsx", "abc123", "abc1234", "abcd1234", "a1234567",
    "letmein", "welcome", "welcome1", "master", "secret", "iloveyou", "hancom", "hwp",
    "hwp1234", "computer", "samsung", "naver", "kakao", "korea", "seoul", "2020", "2021",
    "2022", "2023", "2024", "2025", "2026", "2027", "2024!", "2025!", "2026!", "2027!",
    "aaaa", "aaaaaa", "aaaaaaaa", "a1b2c3d4", "qwer1234", "changeme", "default", "office",
    "document", "report", "unlock",
    # NordPass 2025 한국 상위 + 유출 데이터 상위 (근거: NordPass/세계일보 보도)
    "1111111", "a123456789", "1q2w3e4r5t6y", "qwerty1234", "123qwe", "asd123",
    "7777777", "123456a", "qwe123", "test1",
]

# 키보드 워크(배열 따라 입력) — 한국·글로벌 유출에서 반복 확인되는 유형
#   (근거: NordPass 2025 한국 순위에 1q2w3e4r·1q2w3e4r5t 등 키보드 배열 변형 다수)
_KEYWALK = [
    "qwerty", "qwertyuiop", "qwertyui", "qwerasdf", "asdfgh", "asdfghjkl", "asdfjkl",
    "zxcvbn", "zxcvbnm", "qweasdzxc", "qweasd", "qazwsx", "qazwsxedc", "zaq12wsx",
    "zaq1xsw2", "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "1q2w3e4r5t6y", "1qaz2wsx",
    "1qaz2wsx3edc", "q1w2e3r4", "a1s2d3f4", "1a2b3c4d", "1234qwer", "qwer1234",
    "qwer!@#$", "!q@w#e$r", "1q2w3e4r!", "qwert", "asdfg", "mnbvcxz", "poiuytrewq",
]


def gen_hiprob():
    """근거 기반 고확률 1단계: 상위 유출 암호 + 키보드 워크 + 반복/연속 숫자."""
    seen = set()
    def emit(x):
        if x and x not in seen:
            seen.add(x); return True
        return False
    for x in _COMMON:
        if emit(x): yield x
    for x in _KEYWALK:
        if emit(x): yield x
    # 같은 숫자/문자 반복 (예: 1111111, 000000, aaaaaa) — 길이 4~12
    for ch in "0123456789":
        for L in range(4, 13):
            x = ch * L
            if emit(x): yield x
    for ch in "abcdefghijklmnopqrstuvwxyz":
        for L in range(4, 9):
            x = ch * L
            if emit(x): yield x
    # 연속 숫자(오름/내림) 길이 4~10
    asc = "0123456789"
    for L in range(4, 11):
        for s in range(0, 11 - L):
            seg = asc[s:s + L]
            if emit(seg): yield seg
            if emit(seg[::-1]): yield seg[::-1]


def gen_dates():
    # 날짜 단독 + 특수문자 1개(예: 850821!, 20241220!) — 국내 문서에서 매우 흔함
    sufs = [""] + _SPEC_SINGLE
    for y in range(1945, 2036):
        for m in range(1, 13):
            for d in range(1, 32):
                base = "%04d%02d%02d" % (y, m, d)
                for s in sufs:
                    yield base + s
    for y in range(100):
        for m in range(1, 13):
            for d in range(1, 32):
                base = "%02d%02d%02d" % (y, m, d)
                for s in sufs:
                    yield base + s
    for m in range(1, 13):
        for d in range(1, 32):
            base = "%02d%02d" % (m, d)
            for s in sufs:
                yield base + s


# 한글 상용어 (두벌식 영문 모드로 자주 쓰이는 단어들)
_KO_COMMON = [
    "안녕", "안녕하세요", "사랑", "사랑해", "사랑해요", "비밀", "비밀번호", "암호",
    "바보", "행복", "대박", "홍길동", "대한민국", "보안", "회사", "문서", "한글",
    "컴퓨터", "사과", "하늘", "구름", "바다", "자유", "평화", "성공", "부자",
    "천사", "공주", "왕자", "엄마", "아빠", "가족", "친구", "학교", "선생님",
    "대통령", "전발", "발송", "기안", "결재", "보고", "공문", "인사", "총무",
]


def gen_ko_common():
    """한글 상용어의 두벌식 영문 변환 + 가벼운 접미 (예: 사랑 -> tkfkd, tkfkd!)."""
    seen = set()
    for w in _KO_COMMON:
        q = _hangul_to_qwerty(w)
        for b in (q, (q[:1].upper() + q[1:]) if q else q):
            for s in _PLIGHT + _SPEC_COMBOS:
                cand = b + s
                if cand not in seen:
                    seen.add(cand)
                    yield cand


# 한글 상용어 사전 (wordfreq 빈도 데이터, 순수 한글 2~4음절) — 자동모드 광역 커버용
_KO_DICT_SUF = ["", "1", "12", "123", "1234", "12345", "!", "1!", "2!",
                "00", "01", "123!", "1234!", "2023", "2024", "2025", "2026", "2027"]


def _load_ko_dict():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ko_dict.txt")
    try:
        with open(path, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip()]
    except OSError:
        return []


_KO_DICT = _load_ko_dict()


def gen_ko_dict():
    """사전 단어(두벌식 변환) + 소수 경량 접미. 힌트 없이도 흔한 한글 암호를 커버."""
    seed = set(_KO_COMMON)
    for w in _KO_DICT:
        if w in seed:
            continue
        q = _hangul_to_qwerty(w)
        # 대소문자 변형: 원형 q, (쌍자음 포함 시) Shift 미입력 소문자형, 첫글자 대문자(정책형).
        bases = [q]
        low = q.lower()
        if low != q:
            bases.append(low)                       # 빠른→qkfrkdd (Shift 생략) 등
        cap = (q[:1].upper() + q[1:]) if q else q
        if cap != q and cap not in bases:
            bases.append(cap)                       # 대문자+숫자+특수 정책 대응
        for b in bases:
            for s in _KO_DICT_SUF:
                yield b + s


def count_ko_dict():
    # 평균 변형 수는 단어마다 다르므로 상한(×3)으로 ETA 근사
    return max(0, len(_KO_DICT)) * len(_KO_DICT_SUF) * 2


def gen_num_spec():
    """숫자 + 특수문자 조합 (예: 89610!, 0821!, !1234, 1234!@). 자동모드에서 흔한 유형."""
    # 숫자(1~6자리) + 특수 1개  → 가장 흔함 (예: 89610!)
    for num in gen_brute("d", 1, 6):
        for s in _SPEC_SINGLE:
            yield num + s
    # 짧은 숫자(1~4자리) + 특수 2개, 그리고 특수 + 숫자
    for num in gen_brute("d", 1, 4):
        for s in _SPEC_PAIRS:
            yield num + s
        for s in _SPEC_SINGLE:
            yield s + num


def count_num_spec():
    d16 = sum(10 ** L for L in range(1, 7))   # 1,111,110
    d14 = sum(10 ** L for L in range(1, 5))   # 11,110
    return d16 * len(_SPEC_SINGLE) + d14 * (len(_SPEC_PAIRS) + len(_SPEC_SINGLE))


def gen_auto():
    """옵션 없이 쓸 수 있는 자동 단계 (싼 것 → 비싼 것)."""
    yield from gen_hiprob()                 # 근거 기반 고확률(상위 유출·키보드워크·반복/연속)
    yield from gen_ko_common()              # 한글 상용어(엄선 44) 두벌식 영문
    yield from gen_ko_dict()                # 한글 상용어 사전(수천~수만, 두벌식) + 경량 접미
    yield from gen_dates()                  # 날짜(생일 등)
    yield from gen_brute("d", 1, 6)        # 숫자 1~6자리
    yield from gen_num_spec()               # 숫자 + 특수문자 (예: 89610!)
    yield from gen_brute("l", 1, 5)        # 영소문자 1~5자리
    yield from gen_brute("ld", 1, 5)       # 영소문+숫자 1~5자리
    yield from gen_brute("d", 7, 8)        # 숫자 7~8자리
    yield from gen_brute("l", 6, 6)        # 영소문자 6자리
    yield from gen_brute("ld", 6, 6)       # 영소문+숫자 6자리
    yield from gen_brute("d", 9, 10)       # 숫자 9~10자리
    yield from gen_brute("luds", 1, 6)     # 전체문자 1~6자리
    yield from gen_brute("luds", 7, 8)     # 전체문자 7~8자리 (매우 오래 걸림)


def count_space(gen_kind, **kw):
    """탐색 공간 크기 추정 (가능할 때만)."""
    if gen_kind == "mask":
        pools = _expand_mask(kw["mask"])
        n = 1
        for p in pools:
            n *= len(p)
        return n
    if gen_kind == "brute":
        chars = "".join(_CHARSETS[c] for c in kw["charset"] if c in _CHARSETS) or kw["charset"]
        return sum(len(chars) ** L for L in range(kw["lo"], kw["hi"] + 1))
    return None


# ==========================================================================
# 멀티프로세싱 검증 엔진
# ==========================================================================
_WORKER = {"params": None, "verify": None}


def _worker_init(params, verify_fn):
    _WORKER["params"] = params
    _WORKER["verify"] = verify_fn


def _worker_check(chunk):
    verify = _WORKER["verify"]
    params = _WORKER["params"]
    for pw in chunk:
        if verify(pw, params):
            return (len(chunk), pw)
    return (len(chunk), None)


def _chunked(iterable, size):
    it = iter(iterable)
    while True:
        chunk = list(itertools.islice(it, size))
        if not chunk:
            return
        yield chunk


# --------------------------------------------------------------------------
# junorouse C 가속 (libjuno.so / .dll / .dylib, 있으면 자동 사용)
# --------------------------------------------------------------------------
_JUNO = None
try:
    import ctypes as _ct

    _juno_names = (
        ("libjuno.dll",) if sys.platform.startswith("win")
        else ("libjuno.dylib", "libjuno.so") if sys.platform == "darwin"
        else ("libjuno.so",)
    )
    _juno_bases = [os.path.dirname(os.path.abspath(__file__))]
    if getattr(sys, "_MEIPASS", None):
        _juno_bases.insert(0, sys._MEIPASS)
    for _base in _juno_bases:
        for _nm in _juno_names:
            _juno_path = os.path.join(_base, "native", _nm)
            if os.path.exists(_juno_path):
                _JUNO = _ct.CDLL(_juno_path)
                _JUNO.juno_scan.restype = _ct.c_int
                _JUNO.juno_scan.argtypes = [_ct.c_char_p, _ct.c_int, _ct.c_char_p,
                                            _ct.c_int, _ct.c_char_p, _ct.c_char_p]
                # 키유도(SHA1)까지 C 에서 수행하는 신규 진입점(있으면 사용). 구 라이브러리는 없음 → 폴백.
                if hasattr(_JUNO, "juno_scan_pw"):
                    _JUNO.juno_scan_pw.restype = _ct.c_int
                    _JUNO.juno_scan_pw.argtypes = [_ct.c_char_p, _ct.POINTER(_ct.c_int), _ct.c_int,
                                                   _ct.c_char_p, _ct.c_int, _ct.c_char_p, _ct.c_char_p]
                break
        if _JUNO is not None:
            break
except Exception:
    _JUNO = None


def _hwp_pw_bytes(pw):
    """junorouse KDF 입력 바이트 (UTF-8). _hwp_derive_key 와 반드시 동일해야 한다."""
    return pw.encode("utf-8")


def _juno_fast_crack(target, candidates, total, workers, progress_cb=None, stop_event=None):
    """libjuno 로 junorouse 를 대량 스캔. C(스레드, GIL 해제) 로 CFB 복호화 후
    필터 통과분만 파이썬이 inflate 로 최종 확인한다."""
    import threading
    params = target.verify_params()
    ct = params["ct"]
    # C가 첫 블록으로 걸러 통과분만 전체 복호(juno_cfb_screen) → dec_out 는 전체 길이 유지.
    ct_len = (len(ct) // 16) * 16
    ct = bytes(ct[:ct_len])
    workers = workers or max(1, cpu_count())
    start = time.time()
    tried = 0
    found = None
    BATCH = 8192

    for batch in _chunked(candidates, BATCH):
        if stop_event is not None and stop_event.is_set():
            break
        n = len(batch)
        # juno_scan_pw 가 있으면 키유도(SHA1)까지 C(스레드, GIL 해제)에서 수행한다.
        # 파이썬은 인코딩·오프셋만 만들면 되어, 직렬 SHA1 병목이 사라진다(실측 ~4배).
        use_pw = hasattr(_JUNO, "juno_scan_pw")
        if use_pw:
            pwbuf = bytearray()
            offs = (_ct.c_int * (n + 1))()
            acc = 0
            for i, pw in enumerate(batch):
                b = _hwp_pw_bytes(pw)
                offs[i] = acc
                pwbuf += b
                acc += len(b)
            offs[n] = acc
            pwbytes = bytes(pwbuf)
        else:
            keys = bytearray(n * 16)
            for i, pw in enumerate(batch):
                keys[i * 16:i * 16 + 16] = _hwp_derive_key(pw)
        # 워커별로 구간을 나눠 각자 버퍼로 스캔 (버퍼 공유 없음)
        step = (n + workers - 1) // workers
        results = [None] * workers

        def work(w, lo, hi):
            cnt = hi - lo
            if cnt <= 0:
                results[w] = (lo, hi, None, None)
                return
            dec = _ct.create_string_buffer(cnt * ct_len)
            fl = _ct.create_string_buffer(cnt)
            if use_pw:
                sub = (_ct.c_int * (cnt + 1))()
                for j in range(cnt + 1):
                    sub[j] = offs[lo + j]     # 절대 오프셋(스레드는 pwbytes 의 자기 구간만 읽음)
                _JUNO.juno_scan_pw(pwbytes, sub, cnt, ct, ct_len, dec, fl)
            else:
                kb = bytes(keys[lo * 16:hi * 16])
                _JUNO.juno_scan(kb, cnt, ct, ct_len, dec, fl)
            results[w] = (lo, hi, dec.raw, fl.raw)

        threads = []
        for w in range(workers):
            lo = w * step
            hi = min(n, lo + step)
            t = threading.Thread(target=work, args=(w, lo, hi))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

        for w in range(workers):
            r = results[w]
            if r is None:
                continue
            lo, hi, dec, fl = r
            if dec is None:
                continue
            for j in range(hi - lo):
                if fl[j]:
                    d = dec[j * ct_len:(j + 1) * ct_len]
                    try:
                        inf = zlib.decompressobj(-15).decompress(d)
                    except Exception:
                        continue
                    # DocInfo 는 첫 레코드 0x10/level0 로 선게이트, BodyText 폴백은 생략.
                    # (is_doc=False 인데 0x10 을 요구하면 BodyText 정답을 놓친다)
                    if params.get("is_doc", True) and not HwpTarget._head_ok(inf):
                        continue
                    # 최종 확정: 전체 레코드 워크(verify 가 is_doc 분기 처리)
                    if HwpTarget.verify(batch[lo + j], params):
                        found = batch[lo + j]
                        break
            if found is not None:
                break
        tried += n
        _rate = tried / (time.time() - start) if time.time() > start else 0
        if progress_cb is not None:
            progress_cb(tried, total, _rate)
        else:
            _progress(tried, total, start)
        if found is not None:
            break

    dt = time.time() - start
    rate = tried / dt if dt > 0 else 0
    return found, tried, dt, rate


def run_attack(target, candidates, total=None, workers=None, chunk=None,
               progress_cb=None, stop_event=None):
    params = target.verify_params()
    # PC junorouse + C 라이브러리 → 고속 경로 (ct >= 16B 일 때만)
    if params.get("scheme") == "junorouse" and _JUNO is not None and len(params.get("ct", b"")) >= 16:
        return _juno_fast_crack(target, candidates, total, workers,
                                progress_cb=progress_cb, stop_event=stop_event)
    if chunk is None:
        scheme = params.get("scheme")
        chunk = 32 if scheme == "junorouse" else (500 if scheme == "mobile_des" else 64)
    verify = target.verify
    workers = workers or max(1, cpu_count())
    start = time.time()
    tried = 0
    found = None

    def _report():
        if progress_cb is not None:
            r = tried / (time.time() - start) if time.time() > start else 0
            progress_cb(tried, total, r)
        else:
            _progress(tried, total, start)

    if workers == 1:
        report_every = max(1, min(2000, chunk * 4))
        for pw in candidates:
            if stop_event is not None and stop_event.is_set():
                break
            tried += 1
            if verify(pw, params):
                found = pw
                break
            if tried % report_every == 0:
                _report()
    else:
        with Pool(workers, initializer=_worker_init, initargs=(params, verify)) as pool:
            for n, result in pool.imap_unordered(_worker_check, _chunked(candidates, chunk)):
                tried += n
                if result is not None:
                    found = result
                    pool.terminate()
                    break
                if stop_event is not None and stop_event.is_set():
                    pool.terminate()
                    break
                _report()
    dt = time.time() - start
    rate = tried / dt if dt > 0 else 0
    return found, tried, dt, rate


def _progress(tried, total, start):
    dt = time.time() - start
    rate = tried / dt if dt > 0 else 0
    if total:
        pct = 100.0 * tried / total
        eta = (total - tried) / rate if rate > 0 else 0
        sys.stderr.write(
            "\r  시도 %d / %d (%.1f%%)  %.0f개/초  ETA %s      "
            % (tried, total, pct, rate, _fmt_eta(eta))
        )
    else:
        sys.stderr.write("\r  시도 %d  %.0f개/초      " % (tried, rate))
    sys.stderr.flush()


def _fmt_eta(sec):
    sec = int(sec)
    if sec < 60:
        return "%ds" % sec
    if sec < 3600:
        return "%dm%ds" % (sec // 60, sec % 60)
    if sec < 86400:
        return "%dh%dm" % (sec // 3600, (sec % 3600) // 60)
    return "%dd%dh" % (sec // 86400, (sec % 86400) // 3600)


# ==========================================================================
# CLI
# ==========================================================================
def build_candidates(args, target=None):
    """선택된 공격 모드들을 하나의 후보 스트림으로 연결.
    우선순위: --try(직접 지정) → 문서 정보(로그온명·날짜) → --words/자동 힌트 →
    --dict → --mask → --brute → --auto.
    """
    total = 0
    gens = []

    # 1) 사용자가 --try 로 직접 지정한 후보는 항상 최우선
    if args.__dict__.get("try"):
        vals = list(gen_try(args.__dict__["try"]))
        gens.append(iter(vals))
        total += len(vals)

    # 2) 단어 힌트 + 메타데이터 자동 힌트 수집
    words, users, dates = [], [], []
    if args.words:
        words += args.words.replace(",", " ").split()
    if args.wordlist:
        with open(args.wordlist, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                words += line.replace(",", " ").split()
    # 메타데이터 자동 힌트(파일명·작성자) — 자동모드이고 --no-auto-hint 아닐 때
    if args.auto and not args.__dict__.get("no_auto_hint"):
        users, dates = _doc_meta(target)
        meta = _file_hints(args.file) + (_summary_hints(target) if target is not None else []) + users
        meta = list(dict.fromkeys(meta))
        if meta:
            print("[*] 자동 힌트(파일명·메타데이터): %s" % ", ".join(meta[:10]) + (" …" if len(meta) > 10 else ""))
            words += [w for w in meta if w not in words]
    if users or dates:
        print("[*] 문서 정보 우선 후보: 로그온명 %s / 날짜 %s" % (", ".join(users) or "없음", ", ".join(dates) or "없음"))
        meta_cands = list(gen_doc_meta(users, dates))
        gens.append(iter(meta_cands))
        if total is not None:
            total += len(meta_cands)
    if words:
        gens.append(gen_words(words))
        c = count_words(words)
        total = (total + c) if (total is not None and not args.dict) else None

    # 3) 사전·마스크·무차별·자동
    if args.dict:
        gens.append(gen_dict(args.dict, rules=args.rules))
        total = None  # 규칙 적용 시 정확한 수 추정 생략
    if args.mask:
        gens.append(gen_mask(args.mask))
        c = count_space("mask", mask=args.mask)
        total = (total + c) if (total is not None and not args.dict) else None
    if args.brute:
        gens.append(gen_brute(args.charset, args.min, args.max))
        c = count_space("brute", charset=args.charset, lo=args.min, hi=args.max)
        total = (total + c) if (total is not None and not args.dict) else None
    if args.auto:
        gens.append(gen_auto())
        total = None  # 자동 모드는 개방형이라 총량 미상
    return itertools.chain(*gens), total


def _save_timeline(path, pw, out_path):
    """타임라인을 화면에 출력하고 CSV 로 저장. 성공 여부를 반환."""
    import hwp_timeline
    try:
        rep = hwp_timeline.from_file(path, pw)
        hwp_timeline.write_csv(rep, out_path)
    except Exception as e:
        print("[!] 타임라인 작성 실패: %s" % e)
        return False
    print("[*] 타임라인 (한국시간)")
    for e in rep["events"]:
        print("    %-23s  %s  %s: %s" % (e["time"], e["level"], e["source"], e["event"]))
    for n in rep["notes"]:
        print("    - %s" % n)
    print("[+] 타임라인 저장 -> %s" % out_path)
    return True


def main():
    ap = argparse.ArgumentParser(
        description="HWP/HWPX 열기암호 복구 도구 (본인 권한 문서 전용)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("file", help="대상 .hwp / .hwpx 파일")
    ap.add_argument("--auto", action="store_true", help="자동 모드 (옵션 없이: 흔한 암호→날짜→숫자→영문 단계)")
    ap.add_argument("--no-auto-hint", dest="no_auto_hint", action="store_true", help="파일명·메타데이터 자동 힌트 사용 안 함")
    ap.add_argument("--words", help="후보 단어 (이름·부서·사업명 등, 쉼표/공백 구분) — 패턴 조합 탐색")
    ap.add_argument("--wordlist", help="후보 단어 목록 파일 (한 줄에 하나)")
    ap.add_argument("--try", dest="try", help="후보 암호 직접 지정 (쉼표 구분)")
    ap.add_argument("--dict", help="사전 파일 (한 줄에 한 단어)")
    ap.add_argument("--rules", action="store_true", help="사전 단어에 변형 규칙 적용")
    ap.add_argument("--mask", help="마스크 (?l ?u ?d ?s ?a, 리터럴 가능). 예: ?d?d?d?d")
    ap.add_argument("--brute", action="store_true", help="무차별 공격")
    ap.add_argument("--charset", default="ld", help="무차별 문자셋 조합 l/u/d/s (기본 ld)")
    ap.add_argument("--min", type=int, default=1, help="무차별 최소 길이 (기본 1)")
    ap.add_argument("--max", type=int, default=6, help="무차별 최대 길이 (기본 6)")
    ap.add_argument("--workers", type=int, default=0, help="프로세스 수 (0=자동)")
    ap.add_argument("--out", help="복구 성공 시 암호 없는 파일 저장 경로")
    ap.add_argument("--timeline", metavar="CSV", help="문서 안에 남은 시각을 정리해 CSV 로 저장 (.hwp 전용, 단독 사용 가능)")
    args = ap.parse_args()

    if not os.path.isfile(args.file):
        ap.error("파일이 없습니다: %s" % args.file)
    if args.timeline and (os.path.realpath(args.timeline) == os.path.realpath(args.file)
                          or args.timeline.lower().endswith((".hwp", ".hwpx"))):
        ap.error("--timeline 에는 문서가 아니라 저장할 CSV 경로를 지정하세요.")
    attack = (args.auto or args.words or args.wordlist or args.__dict__.get("try") or args.dict or args.mask or args.brute)
    if args.timeline and not attack:
        sys.exit(0 if _save_timeline(args.file, None, args.timeline) else 2)
    if not attack:
        ap.error("공격 모드를 하나 이상 지정하세요 (--auto / --words / --try / --dict / --mask / --brute).")

    print("[*] AES 백엔드: %s" % (_AES_BACKEND or "없음(!)"))
    try:
        target = open_target(args.file)
    except NotImplementedError as e:
        print("[!] %s" % e)
        sys.exit(2)
    except Exception as e:
        print("[!] 파일 열기 실패: %s" % e)
        sys.exit(2)

    with target:
        print("[*] 형식: %s" % target.format_name)
        print("[*] 암호화 검증 항목: %s" % getattr(target, "vt", "?"))

        candidates, total = build_candidates(args, target)
        workers = args.workers or max(1, cpu_count())
        print("[*] 코어: %d  탐색공간: %s" % (workers, total if total else "미상"))
        print("[*] 공격 시작...")

        found, tried, dt, rate = run_attack(target, candidates, total=total, workers=workers)
        sys.stderr.write("\n")

        if found is None:
            print("[-] 실패: 후보 안에서 암호를 찾지 못했습니다. (%d개 시도, %.1f초)" % (tried, dt))
            if args.timeline:
                _save_timeline(args.file, None, args.timeline)
            sys.exit(1)

        print("[+] 암호 발견: %r  (%d개 시도, %.1f초, %.0f개/초)" % (found, tried, dt, rate))
        if args.out:
            try:
                target.decrypt_to(found, args.out)
                print("[+] 복호화 완료 -> %s" % args.out)
            except Exception as e:
                print("[!] 복호화 중 오류: %s" % e)
        if args.timeline:
            _save_timeline(args.file, found, args.timeline)


if __name__ == "__main__":
    main()
