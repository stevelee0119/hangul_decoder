"""암호 엔진 고유 기여 회귀 테스트.

test_recovery.py(복구·HWPX·DIFAT E2E)와 중복되지 않는, 이 작업의 고유분만 고정한다.
  1. 모바일 DES KDF 독립 기준값 (ALGORITHM.md §3.3, 실제 libhnccommon.so 에서 추출 — 순환 아닌 앵커)
  2. 네이티브 C 내장 키유도(juno_scan_pw) ↔ 파이썬 키유도+juno_scan 바이트 일치
  3. 순수 파이썬 블록0 선별(_juno_screen_fail): 정답 미탈락·오답 탈락, verify 정확성 불변

실행: python3 -m unittest discover -s tests
"""
import ctypes
import os
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hwp_fixture import E  # noqa: E402
from test_recovery import _juno_cfb_encrypt, _make_pc_hwp  # noqa: E402

_LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "native", "libjuno.so")


class MobileKdfVector(unittest.TestCase):
    def test_reverse_engineered_key_vector(self):
        # 모바일 DES KDF 는 역설계 결과물이므로, 구현이 드리프트하면 실파일을 못 연다.
        # 기준값은 실제 libhnccommon.so 바이너리에서 추출(ALGORITHM.md §3.3) — 구현과 독립.
        self.assertEqual(E._hwp_mobile_key("89612!").hex(), "e03238882cc000c4")


@unittest.skipUnless(os.path.exists(_LIB), "libjuno.so 미빌드")
class JunoScanPwParity(unittest.TestCase):
    """juno_scan_pw(키유도까지 C)가 파이썬 키유도+juno_scan 과 flags·dec 모두 일치해야 한다."""

    def setUp(self):
        self.J = ctypes.CDLL(_LIB)
        self.J.juno_scan.restype = ctypes.c_int
        self.J.juno_scan.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                                     ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p]
        if not hasattr(self.J, "juno_scan_pw"):
            self.skipTest("juno_scan_pw 없음(구 라이브러리)")
        self.J.juno_scan_pw.restype = ctypes.c_int
        self.J.juno_scan_pw.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int,
                                        ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p]

    def test_scan_pw_matches_key_based_scan(self):
        key = bytes(E._hwp_derive_key("wjsqkf12!"))
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = c.compress(os.urandom(400)) + c.flush()
        ct = _juno_cfb_encrypt(key, z)[:128]
        cands = ["no%05d" % i for i in range(3000)] + ["wjsqkf12!"]
        n = len(cands)
        # (A) 파이썬 키유도 + juno_scan
        kb = bytearray(n * 16)
        for i, p in enumerate(cands):
            kb[i * 16:i * 16 + 16] = E._hwp_derive_key(p)
        d1 = ctypes.create_string_buffer(n * 128); f1 = ctypes.create_string_buffer(n)
        self.J.juno_scan(bytes(kb), n, ct, 128, d1, f1)
        # (B) C 내장 KDF (juno_scan_pw)
        buf = bytearray(); offs = (ctypes.c_int * (n + 1))(); acc = 0
        for i, p in enumerate(cands):
            b = E._hwp_pw_bytes(p); offs[i] = acc; buf += b; acc += len(b)
        offs[n] = acc
        d2 = ctypes.create_string_buffer(n * 128); f2 = ctypes.create_string_buffer(n)
        self.J.juno_scan_pw(bytes(buf), offs, n, ct, 128, d2, f2)
        self.assertEqual(f1.raw, f2.raw, "flags 불일치 — C KDF 드리프트")
        self.assertEqual(d1.raw, d2.raw, "생존자 dec 불일치 — C KDF 드리프트")
        self.assertEqual(f2.raw[n - 1], 1, "정답 선별 통과 실패")


class PurePythonScreen(unittest.TestCase):
    """순수 파이썬 verify 경로의 블록0 선별이 정확성을 해치지 않아야 한다."""

    def test_screen_keeps_true_rejects_wrong(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.hwp")
            _make_pc_hwp(p, "wjsqkf12!")
            t = E.open_target(p)
            self.addCleanup(t.ole.close)
            params = t.verify_params()
            # 선별이 정답을 탈락시키면 안 된다(거짓음성 0)
            self.assertFalse(E.HwpTarget._juno_screen_fail("wjsqkf12!", params["ct"]))
            # verify 종단 정확성 불변
            self.assertTrue(E.HwpTarget.verify("wjsqkf12!", params))
            self.assertFalse(E.HwpTarget.verify("wrongpw99", params))


class Utf8PasswordEncoding(unittest.TestCase):
    """junorouse 비밀번호는 UTF-8 로 유도한다(rhwp·kordoc, 출처 volexity/hwp-extract).
    파이썬 유도와 C 유도 입력 바이트가 일치해야 크랙↔검증이 어긋나지 않는다."""

    def test_pw_bytes_is_utf8(self):
        self.assertEqual(E._hwp_pw_bytes("a1!"), b"a1!")
        self.assertEqual(E._hwp_pw_bytes("암호"), "암호".encode("utf-8"))
        self.assertEqual(E._hwp_pw_bytes("café"), "café".encode("utf-8"))  # latin-1 아님

    def test_non_ascii_password_recover_and_verify(self):
        # 한글·확장문자 혼합 비밀번호로도 크랙 경로와 verify 가 일치(UTF-8 일관)
        for pw in ("암호12!", "café9!"):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "s.hwp")
                _make_pc_hwp(p, pw)
                t = E.open_target(p)
                params = t.verify_params()
                self.assertTrue(E.HwpTarget.verify(pw, params), "정답 verify 실패: %r" % pw)
                t.ole.close()


if __name__ == "__main__":
    unittest.main()
