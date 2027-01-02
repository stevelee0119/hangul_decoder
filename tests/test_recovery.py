"""핵심 복구·복호화·CLI 우선순위·두벌식·DIFAT·GUI 힌트 종합 테스트.

실행: python3 -m unittest discover -s tests -v
"""
import base64
import contextlib
import hashlib
import io
import itertools
import os
import struct
import sys
import tempfile
import types
import unicodedata
import unittest
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import olefile  # noqa: E402
from cryptography.hazmat.backends import default_backend  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

from hwp_fixture import E, ROOT, encrypted_hwp, filetime, record  # noqa: E402
from ole_writer import write_ole  # noqa: E402


def _juno_cfb_encrypt(key, plain):
    """junorouse 1-bit CFB 암호화 (테스트용 합성 PC .hwp 생성)."""
    enc = E._ecb_encryptor(key)
    out = bytearray(len(plain))
    reg = bytearray(16)
    for off in range(0, len(plain), 16):
        blk = plain[off:off + 16]
        inp = bytearray(16)
        inp[:len(blk)] = blk
        for i in range(128):
            o = enc(bytes(reg))
            msb = o[0]
            bi, bp = i >> 3, i & 7
            cbit = ((inp[bi] >> (7 - bp)) & 1) ^ ((msb & 0x80) >> 7)
            inp[bi] = (inp[bi] & ~(1 << (7 - bp))) | (cbit << (7 - bp))
            E._hwp_shift(reg, cbit)
        out[off:off + len(blk)] = inp[:len(blk)]
    return bytes(out)


def _make_pc_hwp(path, pw, docinfo=None):
    """PC 한글(EncryptVersion 4, junorouse) 합성 .hwp 생성."""
    if docinfo is None:
        docinfo = record(0x10, b"\x00" * 26) + record(0x11, b"\x00" * 100) + record(0x12, b"abcde" * 30)
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    raw = co.compress(docinfo) + co.flush()
    key = E._hwp_derive_key(pw)
    enc = _juno_cfb_encrypt(key, raw) + b"\x00" * 8 + E.HwpTarget._MAGIC + b"\x00" * 4
    fh = bytearray(256)
    fh[:17] = b"HWP Document File"
    struct.pack_into("<I", fh, 32, 0x05000300)
    struct.pack_into("<I", fh, 36, 0x03)   # compressed + encrypted
    struct.pack_into("<I", fh, 44, 4)      # EncryptVersion 4 = PC junorouse
    write_ole([("FileHeader", bytes(fh)), ("DocInfo", enc)], path)
    return docinfo


def _make_hwpx(path, pw, body_xml=b"<hs:sec>hello hangul</hs:sec>"):
    """ODF 암호화 HWPX 합성 파일 생성."""
    salt = b"0123456789abcdef"
    iv = b"fedcba9876543210"
    it = 1024
    ks = 32
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    deflated = co.compress(body_xml) + co.flush()
    # PKCS7/zero padding to 16 bytes for AES-CBC
    pad_len = 16 - (len(deflated) % 16)
    padded = deflated + bytes([pad_len] * pad_len)
    start = hashlib.sha256(pw.encode("utf-8")).digest()
    dk = hashlib.pbkdf2_hmac("sha1", start, salt, it, ks)
    enc = Cipher(algorithms.AES(dk), modes.CBC(iv), backend=default_backend()).encryptor()
    ct = enc.update(padded) + enc.finalize()
    chk = base64.b64encode(hashlib.sha256(body_xml[:1024]).digest()).decode("ascii")
    manifest = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
        '<manifest:file-entry full-path="Contents/section0.xml" media-type="application/xml">'
        '<manifest:encryption-data checksum-type="SHA256/1K" checksum="%s">'
        '<manifest:algorithm algorithm-name="http://www.w3.org/2001/04/xmlenc#aes256-cbc" initialisation-vector="%s"/>'
        '<manifest:key-derivation key-derivation-name="PBKDF2" iteration-count="%d" key-size="%d" salt="%s"/>'
        '</manifest:encryption-data></manifest:file-entry>'
        '</manifest:manifest>'
    ) % (chk, base64.b64encode(iv).decode(), it, ks, base64.b64encode(salt).decode())
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Contents/section0.xml", ct)
        zf.writestr("META-INF/manifest.xml", manifest.encode("utf-8"))
        # 의도적으로 mimetype 을 뒤에 넣어 decrypt_to 가 맨 앞으로 정렬하는지 검증
        zf.writestr(zipfile.ZipInfo("mimetype"), b"application/hwp+zip", zipfile.ZIP_STORED)
    return body_xml


class CoreRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def test_pc_junorouse_recover_and_decrypt_non_aligned(self):
        src = os.path.join(self.tmp, "pc.hwp")
        out = os.path.join(self.tmp, "pc_dec.hwp")
        docinfo = _make_pc_hwp(src, "wjsqkf2027!")
        with E.open_target(src) as t:
            self.assertEqual(t.scheme, "junorouse")
            found, _, _, _ = E.run_attack(t, ["wrong1", "wrong2", "wjsqkf2027!"], workers=1, progress_cb=lambda *a: None)
            self.assertEqual(found, "wjsqkf2027!")
            t.decrypt_to(found, out)
        with olefile.OleFileIO(out) as ole:
            self.assertEqual(ole.openstream("DocInfo").read(), docinfo)
            fh = ole.openstream("FileHeader").read()
            self.assertEqual(struct.unpack("<I", fh[36:40])[0] & 0x3, 0)
            self.assertEqual(struct.unpack("<I", fh[44:48])[0], 0)

    def test_hwpx_recover_and_decrypt_preserves_manifest_and_mimetype_order(self):
        src = os.path.join(self.tmp, "doc.hwpx")
        out = os.path.join(self.tmp, "doc_dec.hwpx")
        body = _make_hwpx(src, "test2027!")
        with E.open_target(src) as t:
            self.assertEqual(t.format_name, "HWPX")
            found, _, _, _ = E.run_attack(t, ["nope", "test2027!"], workers=1, progress_cb=lambda *a: None)
            self.assertEqual(found, "test2027!")
            t.decrypt_to(found, out)
        with zipfile.ZipFile(out, "r") as zf:
            names = zf.namelist()
            self.assertEqual(names[0], "mimetype")
            self.assertEqual(zf.getinfo("mimetype").compress_type, zipfile.ZIP_STORED)
            self.assertEqual(zf.read("Contents/section0.xml"), body)
            man = zf.read("META-INF/manifest.xml").decode("utf-8")
            self.assertNotIn("encryption-data", man)
            self.assertIn("manifest:manifest", man)

    def test_try_option_always_runs_before_words_and_auto(self):
        src = os.path.join(self.tmp, "20270102_홍길동.hwp")
        encrypted_hwp(src, "exact_guess", linkdoc_path=r"C:\Users\gildong79\AppData\Local\Temp\prv0.png",
                      modified=filetime(2027, 1, 2, 12, 0, 0))
        args = types.SimpleNamespace(
            file=src, auto=True, no_auto_hint=False, words="홍길동,인사과", wordlist=None,
            dict=None, rules=False, mask=None, brute=False, **{"try": "first_try,exact_guess"},
        )
        with E.open_target(src) as t:
            with contextlib.redirect_stdout(io.StringIO()):
                gen, _ = E.build_candidates(args, t)
            first_two = list(itertools.islice(gen, 2))
        self.assertEqual(first_two, ["first_try", "exact_guess"])

    def test_hangul_to_qwerty_nfc_nfd_and_2027_word_pattern(self):
        self.assertEqual(E._hangul_to_qwerty("전발"), "wjsqkf")
        self.assertEqual(E._hangul_to_qwerty(unicodedata.normalize("NFD", "전발")), "wjsqkf")
        self.assertEqual(E._hangul_to_qwerty("토끼"), "xhRl")
        self.assertEqual(E._hangul_to_qwerty("ㄱㅏㄳ"), "rkrt")
        cands = list(itertools.islice(E.gen_words(["전발"]), 500))
        self.assertIn("wjsqkf2027", cands)

    def test_large_ole_difat_roundtrip(self):
        out = os.path.join(self.tmp, "big.hwp")
        payload = bytearray(7_200_000)
        for i in range(0, len(payload), 4093):
            payload[i] = (i * 17) & 0xFF
        payload = bytes(payload)
        fh = b"HWP Document File" + b"\x00" * 239
        write_ole([("FileHeader", fh), ("BinData/BIN0001.bin", payload)], out)
        with olefile.OleFileIO(out) as ole:
            self.assertEqual(ole.openstream("FileHeader").read(), fh)
            self.assertEqual(ole.openstream("BinData/BIN0001.bin").read(), payload)

    def test_gui_auto_hints_include_filename_and_summary(self):
        sys.path.insert(0, ROOT)
        try:
            import hwp_recover_gui as G
        except ImportError as e:
            # GUI 툴킷(tkinter) 미탑재 환경에서는 에러가 아니라 skip (핵심 복구 로직과 무관)
            self.skipTest("GUI 모듈 로드 불가: %s" % e)
        src = os.path.join(self.tmp, "20270102_기획재정부_보고.hwp")
        encrypted_hwp(src, "rldjr2027!")
        with E.open_target(src) as t:
            hints = G.extract_auto_hints(src, t)
        self.assertIn("기획재정부", hints)
        self.assertIn("기재", hints)
        self.assertIn("홍길동", hints)


if __name__ == "__main__":
    unittest.main()
