"""타임라인 보고서 테스트. 기준값 일부는 박세율(2021)의 실측 예시에서 가져왔다.

실행: python -m unittest discover -s tests
"""
import csv
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hwp_fixture import ROOT, encrypted_hwp, field, filetime, para, record, reviewer, shape  # noqa: E402

import hwp_timeline as T  # noqa: E402

CREATED = filetime(2020, 11, 1, 9, 0, 0)
SAVED = filetime(2020, 11, 23, 2, 40, 0)
PRV = r"C:\Users\user\AppData\Local\Temp\prv00002eb0bf58.png"   # 논문 11쪽
LOAN_TABLE = 0x59EFE3BA                                          # 논문 30쪽: 2020-11-23 02:26:55
MEMO = "MEMO/65535/1/2078040000/30845625/user3/\\;;"             # 논문 23쪽
TRACK = bytes.fromhex("10000000e407080011001700250001000000") + b"\0" * 8  # 논문 24쪽 덤프


class TimelineCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.src = os.path.join(tmp.name, "src.hwp")

    def make(self, pw="abc1!", times=None, **kw):
        kw.setdefault("created", CREATED)
        kw.setdefault("modified", SAVED)
        encrypted_hwp(self.src, pw, times=times or {"Root Entry": (0, SAVED)}, **kw)

    def events(self, pw="abc1!", source=None):
        rep = T.from_file(self.src, pw)
        return [e for e in rep["events"] if source is None or e["source"] == source]

    def notes(self, pw="abc1!"):
        return "\n".join(T.from_file(self.src, pw)["notes"])


class WithoutPassword(TimelineCase):
    def test_storage_and_summary_times_are_sorted(self):
        self.make(times={"Root Entry": (0, SAVED), "BodyText": (CREATED + 10**7, SAVED - 10**7)})
        got = [(e["time"], e["source"]) for e in self.events(None)]
        self.assertEqual(got, [
            ("2020-11-01 09:00:00.000", "요약정보"), ("2020-11-01 09:00:01.000", "저장소"),
            ("2020-11-23 02:39:59.000", "저장소"), ("2020-11-23 02:40:00.000", "저장소"),
            ("2020-11-23 02:40:00.000", "요약정보"), ("2024-03-14 08:51:50.000", "요약정보")])

    def test_encrypted_body_is_reported_as_missing(self):
        self.make(section=para(0) + shape(b"tbl ", LOAN_TABLE))
        self.assertEqual(self.events(None, "개체번호"), [])
        self.assertIn("암호", self.notes(None))

    def test_preview_temp_name_uses_two_second_units_and_utc(self):
        # bf58 = 23:58:48 UTC = 한국시간 08:58:48 → 최종 저장(02:40) 이전이므로 전날
        self.make(linkdoc_path=PRV)
        e, = self.events(None, "미리보기 경로")
        self.assertEqual((e["time"], e["level"]), ("2020-11-22 08:58:48.000", "추정"))

    def test_template_creation_time_is_flagged(self):
        self.make(created=filetime(2004, 11, 9, 15, 23, 46) + 5350000)
        e = [e for e in self.events(None, "요약정보") if e["time"].startswith("2004")][0]
        self.assertEqual(e["level"], "고정값")

    def test_invalid_time_is_not_an_event(self):
        self.make(printed=filetime(1601, 6, 12, 1, 25, 10))
        self.assertFalse([e for e in self.events(None) if e["time"].startswith("1601")])
        self.assertIn("1601-06-12", self.notes(None))

    def test_media_storage_gap_is_noted(self):
        self.make(extra=[("BinData/BIN0001.png", b"x")],
                  times={"Root Entry": (0, SAVED), "BinData": (CREATED, CREATED)})
        self.assertIn("BinData", self.notes(None))

    def test_deleted_directory_entry_in_free_sector(self):
        self.make()
        old = filetime(2020, 11, 10, 12, 0, 0)
        entry = "BodyText".encode("utf-16-le").ljust(64, b"\0") + struct.pack("<HBB", 18, 1, 1)
        entry = (entry.ljust(100, b"\0") + struct.pack("<QQ", old, old)).ljust(128, b"\0")
        with open(self.src, "r+b") as f:
            f.seek(0, 2)
            f.write(b"\0" * 128 + entry + b"\0" * 256)   # FAT 에 없는 섹터
        got = self.events(None, "미할당 영역")
        self.assertEqual([e["time"] for e in got], ["2020-11-10 12:00:00.000"] * 2)


class AfterUnlock(TimelineCase):
    def test_instance_id_matches_published_example_and_shows_alternative(self):
        self.make(section=para(0) + shape(b"tbl ", LOAN_TABLE))
        e, = self.events(source="개체번호")
        self.assertEqual((e["time"], e["level"]), ("2020-11-23 02:26:55.400", "추정"))
        self.assertIn("2017-06-29", e["note"])
        self.assertIn("표 1", e["event"])

    def test_ids_from_one_session_are_grouped(self):
        ids = [LOAN_TABLE, LOAN_TABLE + 1, LOAN_TABLE + 2, LOAN_TABLE - 864000]   # 마지막은 하루 전
        self.make(section=para(0) + shape(b"tbl ", ids[0]) + shape(b"gso ", ids[1])
                  + field(b"%hlk", "x", ids[2]) + para(ids[3] | 0x80000000))
        got = self.events(source="개체번호")
        self.assertEqual([e["time"][:16] for e in got], ["2020-11-22 02:26", "2020-11-23 02:26"])
        self.assertIn("3개", got[1]["event"])

    def test_template_and_sequential_ids_are_excluded(self):
        self.make(section=para(0xBA0994D2) + shape(b"tbl ", 5) + para(0x80000000))
        self.assertEqual(self.events(source="개체번호"), [])
        self.assertIn("서식", self.notes())

    def test_memo_time_and_author(self):
        self.make(section=para(0) + field(b"%%me", MEMO, 0))
        e, = self.events(source="메모")
        self.assertEqual((e["time"], e["level"]), ("2020-10-25 19:27:47.772", "기록값"))
        self.assertIn("user3", e["event"])

    def test_track_changes_are_merged_per_minute_without_guessing_reviewer(self):
        extra = reviewer("user8") + reviewer("user1") + record(96, TRACK) * 2
        self.make(docinfo_extra=extra)
        e, = self.events(source="변경 추적")
        self.assertEqual(e["time"], "2020-08-17 23:37")
        self.assertIn("2건", e["event"])
        self.assertIn("검토자ID 1", e["event"])
        self.assertNotIn("user", e["event"])
        self.assertIn("user8, user1", self.notes())

    def test_document_without_password(self):
        self.make(pw=None, section=para(0) + shape(b"tbl ", LOAN_TABLE))
        self.assertEqual(len(self.events(None, "개체번호")), 1)

    def test_distribution_seed(self):
        seed = struct.pack("<I", 1605000000) + b"\0" * 252      # 2020-11-10 18:20:00 KST
        self.make(pw=None, extra=[("ViewText/Section0", record(28, seed))])
        e, = self.events(None, "배포용 문서")
        self.assertEqual(e["time"], "2020-11-10 18:20:00.000")

    def test_truncated_records_do_not_crash(self):
        self.make(section=para(0) + shape(b"tbl ", LOAN_TABLE) + record(71, b" lbt\0") + b"\x47\0\xf0")
        self.assertEqual(len(self.events(source="개체번호")), 1)

    def test_wrong_password_is_rejected(self):
        self.make()
        with self.assertRaises(ValueError):
            T.from_file(self.src, "wrong")


class Output(TimelineCase):
    def test_csv_has_hash_events_and_notes(self):
        self.make(section=para(0) + field(b"%%me", MEMO.replace("user3", "a\x1b[31m,\n\"b"), 0))
        out = os.path.join(self.dir, "t.csv")
        T.write_csv(T.from_file(self.src, "abc1!"), out)
        with open(out, encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))
        self.assertEqual(rows[0], ["시각(한국시간)", "출처", "내용", "구분", "원시값", "비고"])
        self.assertTrue(any("SHA-256" in "".join(r) for r in rows))
        self.assertTrue(all(len(r) == 6 and "\x1b" not in "".join(r) for r in rows))

    def cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "hwp_recover.py"), self.src, *args],
                              capture_output=True, text=True, encoding="utf-8",
                              env=dict(os.environ, PYTHONIOENCODING="utf-8"))

    def test_cli(self):
        self.make(section=para(0) + shape(b"tbl ", LOAN_TABLE))
        out = os.path.join(self.dir, "t.csv")
        for args, unlocked in (((), False), (("--try", "nope,abc1!", "--workers", "1"), True)):
            p = self.cli("--timeline", out, *args)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            with open(out, encoding="utf-8-sig") as f:
                self.assertEqual(",개체번호," in f.read(), unlocked)
        p = self.cli("--timeline", self.src)          # 원본 덮어쓰기 방지
        self.assertNotEqual(p.returncode, 0)
        with open(self.src, "rb") as f:
            self.assertEqual(f.read(4), b"\xd0\xcf\x11\xe0")

    @unittest.skipUnless(shutil.which("node"), "node 없음")
    def test_web_version_gives_the_same_report(self):
        section = (para(0xBA0994D2) + shape(b"tbl ", LOAN_TABLE) + shape(b"gso ", LOAN_TABLE + 1) + shape(b"gso ", 5)
                   + field(b"%%me", MEMO, LOAN_TABLE - 864000) + para(0x80000000))
        self.make(pw=None, section=section, linkdoc_path=PRV, printed=filetime(1601, 6, 12, 1, 25, 10),
                  docinfo_extra=reviewer("user8") + record(96, TRACK),
                  extra=[("BinData/BIN0001.png", b"x"), ("ViewText/Section0", record(28, struct.pack("<I", 1605000000) + b"\0" * 252))],
                  times={"Root Entry": (0, SAVED + 1234567), "BinData": (CREATED, CREATED + 9999)})
        with open(self.src, "ab") as f:
            f.write("DocOptions".encode("utf-16-le").ljust(64, b"\0") + struct.pack("<HBB", 22, 1, 1) + b"\0" * 32
                    + struct.pack("<QQ", CREATED, SAVED) + b"\0" * 396)
        js = ("const fs=require('fs'),z=require('zlib');const O=require('./web/hwp_ole.js'),T=require('./web/hwp_timeline.js');"
              "const s=O.readOle(new Uint8Array(fs.readFileSync(process.argv[1])));"
              "const r=T.build(s,(d)=>new Uint8Array(z.inflateRawSync(d)));"
              "process.stdout.write(JSON.stringify(r));")
        p = subprocess.run(["node", "-e", js, self.src], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stderr)
        rep = T.from_file(self.src)
        self.assertGreater(len(rep["events"]), 12)
        self.assertEqual(json.loads(p.stdout), {"events": rep["events"], "notes": rep["notes"]})


if __name__ == "__main__":
    unittest.main()
