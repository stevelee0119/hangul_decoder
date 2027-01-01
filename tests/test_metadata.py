"""복호화 사본의 저장소 시각 보존, 문서 메타데이터 힌트 테스트.

실행: python -m unittest discover -s tests
"""
import os
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import olefile  # noqa: E402

from hwp_fixture import E, ROOT, encrypted_hwp, filetime, linkdoc, summary  # noqa: E402

CREATED = filetime(2023, 11, 5, 8, 51, 50)
MODIFIED = filetime(2024, 3, 14, 0, 30, 0)   # UTC 로는 전날(3/13)
TEMP = r"C:\Users\%s\AppData\Local\Temp\prv00002eb0bf58.png"


class TempDirCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src = os.path.join(tmp.name, "src.hwp")
        self.out = os.path.join(tmp.name, "out.hwp")

    def open(self, path):
        t = E.open_target(path)
        self.addCleanup(t.ole.close)
        return t


class StorageTimes(TempDirCase):
    def test_decrypted_copy_keeps_storage_times(self):
        times = {"Root Entry": (0, MODIFIED + 7), "BodyText": (CREATED + 1, MODIFIED + 2),
                 "DocOptions": (CREATED + 3, MODIFIED + 4)}
        docinfo = encrypted_hwp(self.src, "abc1!", linkdoc_path=TEMP % "x", times=times)
        self.open(self.src).decrypt_to("abc1!", self.out)
        with olefile.OleFileIO(self.out) as ole:
            got = {e.name: (e.createTime, e.modifyTime) for e in [ole.root] + ole.root.kids if e.entry_type != 2}
            self.assertEqual(got, times)
            self.assertEqual(ole.openstream("DocInfo").read(), docinfo)


class LogonName(unittest.TestCase):
    def users(self, path):
        return E._linkdoc_users(linkdoc(path))

    def test_from_users_folder(self):
        self.assertEqual(self.users(TEMP % "gildong79"), ["gildong79"])

    def test_from_xp_short_path(self):
        self.assertEqual(self.users(r"C:\DOCUME~1\HONGGI~1\LOCALS~1\Temp\prv0.png"), ["HONGGI"])

    def test_splits_separators_and_korean_given_name(self):
        self.assertEqual(self.users(TEMP % "hong.gildong"), ["hong.gildong", "hong", "gildong"])
        self.assertEqual(self.users(TEMP % "홍길동"), ["홍길동", "길동"])

    def test_generic_accounts_are_ignored(self):
        for name in ("user", "Administrator", "PC"):
            self.assertEqual(self.users(TEMP % name), [])

    def test_unrelated_or_binary_data(self):
        self.assertEqual(E._linkdoc_users(linkdoc(r"D:\work\a.hwp")), [])
        self.assertEqual(E._linkdoc_users(bytes(range(256)) * 2 + b"x"), [])


class DocumentDates(unittest.TestCase):
    def test_modified_first_in_korean_time(self):
        self.assertEqual(E._summary_dates(summary(CREATED, MODIFIED)), ["20240314", "20231105"])

    def test_template_creation_date_is_ignored(self):
        self.assertEqual(E._summary_dates(summary(filetime(2004, 11, 9, 15, 23, 46), MODIFIED)), ["20240314"])

    def test_empty_truncated_or_bogus(self):
        good = summary(CREATED, MODIFIED)
        self.assertEqual(E._summary_dates(summary(0, filetime(1601, 6, 12, 1, 25, 10))), [])
        for n in range(len(good)):
            E._summary_dates(good[:n])
        self.assertEqual(E._summary_dates(b"\xff" * 200), [])


class SummaryTextHints(TempDirCase):
    def test_title_and_people_only_without_program_version_noise(self):
        encrypted_hwp(self.src, "x", created=CREATED, modified=MODIFIED)
        self.assertEqual(E._summary_hints(self.open(self.src)), ["인사", "발령", "홍길동", "길동", "gildong79"])


class Candidates(TempDirCase):
    def test_generator_covers_dates_name_and_combinations_without_duplicates(self):
        c = list(E.gen_doc_meta(["gildong79"], ["20240314"]))
        for pw in ("20240314", "240314!", "0314", "gildong79!", "Gildong79!@",
                   "gildong79240314", "gildong792024!", "0314gildong79"):
            self.assertTrue(pw in c, pw)
        self.assertEqual(len(c), len(set(c)))
        self.assertLess(len(c), 2000)          # 자동 탐색을 지연시키지 않을 만큼 작아야 한다

    def args(self, **kw):
        base = dict(file=self.src, auto=True, no_auto_hint=False, words=None, wordlist=None, dict=None,
                    rules=False, mask=None, brute=False)
        return types.SimpleNamespace(**dict(base, **kw))

    def head(self, args):
        import contextlib, io, itertools
        with contextlib.redirect_stdout(io.StringIO()):
            gen, _ = E.build_candidates(args, self.open(self.src))
        return list(itertools.islice(gen, 2000))

    def test_cli_auto_tries_document_metadata_first(self):
        encrypted_hwp(self.src, "x", linkdoc_path=TEMP % "gildong79", created=CREATED, modified=MODIFIED)
        self.assertTrue("gildong79240314!" in self.head(self.args()))

    def test_no_auto_hint_disables_it(self):
        encrypted_hwp(self.src, "x", linkdoc_path=TEMP % "gildong79", created=CREATED, modified=MODIFIED)
        self.assertFalse("gildong79!" in self.head(self.args(no_auto_hint=True)))

    def test_recovers_password_built_from_logon_name_and_date(self):
        encrypted_hwp(self.src, "gildong790314!", linkdoc_path=TEMP % "gildong79", modified=MODIFIED)
        t = self.open(self.src)
        found = E.run_attack(t, E.gen_doc_meta(*E._doc_meta(t)), workers=1, progress_cb=lambda *a: None)[0]
        self.assertEqual(found, "gildong790314!")


class WebBundle(unittest.TestCase):
    def test_index_html_embeds_current_sources(self):
        def read(name):
            with open(os.path.join(ROOT, "web", name), encoding="utf-8") as f:
                return f.read()
        html = read("index.html")
        for name in ("hwp_ole.js", "hwp_crypto.js", "hwp_timeline.js", "app.js"):
            self.assertTrue(read(name) in html, name + " 이 index.html 에 반영되지 않음")


if __name__ == "__main__":
    unittest.main()
