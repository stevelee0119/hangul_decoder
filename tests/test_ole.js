/* 실행: node --test tests/test_ole.js  (외부 패키지 불필요) */
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const Ole = require("../web/hwp_ole.js");

const u16 = (s) => new Uint8Array(Buffer.from(s, "utf16le"));
const linkdoc = (p) => u16("\0" + p.slice(1) + "\0\0");
const temp = (n) => linkdoc("C:\\Users\\" + n + "\\AppData\\Local\\Temp\\prv00002eb0bf58.png");
// 한국시간 → FILETIME
const ft = (...a) => { a[1]--; return (BigInt(Date.UTC(...a)) - 9n * 3600000n + 11644473600000n) * 10000n; };
function summary(created, modified) {
  const b = Buffer.alloc(48 + 8 + 16 + 24);
  b.writeUInt16LE(0xFFFE, 0); b.writeUInt32LE(1, 24); b.writeUInt32LE(48, 44);
  b.writeUInt32LE(48, 48); b.writeUInt32LE(2, 52);
  [[12, created], [13, modified]].forEach(([id, v], i) => {
    b.writeUInt32LE(id, 56 + i * 8); b.writeUInt32LE(24 + i * 12, 60 + i * 8);
    b.writeUInt32LE(0x40, 72 + i * 12); b.writeBigUInt64LE(v, 76 + i * 12);
  });
  return new Uint8Array(b);
}

test("저장소 시각이 쓰기→읽기에서 보존된다", () => {
  const t = (n) => Uint8Array.from({ length: 16 }, (_, i) => n + i);
  const times = { "": t(1), "BodyText": t(50), "A/B": t(100) };
  const back = Ole.readOle(Ole.writeOle([["FileHeader", t(0)], ["BodyText/Section0", new Uint8Array(5000)], ["A/B/c", t(9)]], times));
  assert.deepStrictEqual(back.times[""], times[""]);
  assert.deepStrictEqual(back.times["BodyText"], times["BodyText"]);
  assert.deepStrictEqual(back.times["A/B"], times["A/B"]);
  assert.deepStrictEqual(back.times["A"], new Uint8Array(16));
  assert.strictEqual(back.length, 3);
});

test("_LinkDoc 에서 윈도우 로그온명을 뽑는다", () => {
  const users = (d) => Ole.docMeta([["DocOptions/_LinkDoc", d]]).users;
  assert.deepStrictEqual(users(temp("gildong79")), ["gildong79"]);
  assert.deepStrictEqual(users(linkdoc("C:\\DOCUME~1\\HONGGI~1\\LOCALS~1\\Temp\\a.png")), ["HONGGI"]);
  assert.deepStrictEqual(users(temp("hong.gildong")), ["hong.gildong", "hong", "gildong"]);
  assert.deepStrictEqual(users(temp("홍길동")), ["홍길동", "길동"]);
  assert.deepStrictEqual(users(temp("Administrator")), []);
  assert.deepStrictEqual(users(new Uint8Array(257).fill(255)), []);
});

test("힌트용 문자열은 제목·사람 이름 속성만 모은다", () => {
  const props = [[2, "인사 발령"], [4, "홍길동"], [9, "10, 0, 0, 9044 WIN32LEWindows_7"], [20, "2024년 3월 14일 목요일"]];
  const raws = props.map(([, s]) => { const h = Buffer.alloc(8); h.writeUInt32LE(0x1F, 0); h.writeUInt32LE(s.length + 1, 4); const t = Buffer.from(s + "\0", "utf16le"); return Buffer.concat([h, t, Buffer.alloc((4 - t.length % 4) % 4)]); });
  const head = Buffer.alloc(56 + props.length * 8);
  head.writeUInt32LE(48, 44); head.writeUInt32LE(props.length, 52);
  let off = 8 + props.length * 8;
  raws.forEach((r, i) => { head.writeUInt32LE(props[i][0], 56 + i * 8); head.writeUInt32LE(off, 60 + i * 8); off += r.length; });
  const d = new Uint8Array(Buffer.concat([head, ...raws]));
  const words = Buffer.from(Ole.summaryText(d)).toString("utf16le").split("\0").filter(Boolean);
  assert.deepStrictEqual(words, ["인사 발령", "홍길동"]);
  const unknown = new Uint8Array(100).fill(1);
  assert.deepStrictEqual(Ole.summaryText(unknown), unknown); // 구조를 모르면 전체를 그대로 훑는다
});

test("요약정보에서 수정일·생성일을 한국시간으로 뽑는다", () => {
  const dates = (d) => Ole.docMeta([["\x05HwpSummaryInformation", d]]).dates;
  const good = summary(ft(2023, 11, 5, 8, 51), ft(2024, 3, 14, 0, 30));
  assert.deepStrictEqual(dates(good), ["20240314", "20231105"]);
  assert.deepStrictEqual(dates(summary(ft(2004, 11, 9, 15, 23), ft(2024, 3, 14, 0, 30))), ["20240314"]);
  assert.deepStrictEqual(dates(summary(0n, 0n)), []);
  for (let n = 0; n < good.length; n++) dates(good.slice(0, n));
});

test("6.8MB 초과 대용량 OLE(DIFAT) 쓰기→읽기 왕복 무결성", () => {
  const big = new Uint8Array(7_200_000);
  for (let i = 0; i < big.length; i += 4093) big[i] = (i * 31) & 0xff;
  const small = new Uint8Array([1, 2, 3, 4, 5]);
  const raw = Ole.writeOle([["FileHeader", small], ["BinData/BIN0001.bin", big]]);
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  assert.ok(dv.getUint32(44, true) > 109, "FAT 섹터가 109개를 초과해야 함");
  assert.ok(dv.getUint32(72, true) >= 1, "DIFAT 섹터가 1개 이상이어야 함");
  const back = new Map(Ole.readOle(raw));
  assert.deepStrictEqual(back.get("FileHeader"), small);
  const got = back.get("BinData/BIN0001.bin");
  assert.strictEqual(got.length, big.length);
  for (let i = 0; i < big.length; i += 4093) assert.strictEqual(got[i], big[i]);
});

