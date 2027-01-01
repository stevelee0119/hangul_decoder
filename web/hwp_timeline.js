/* HWP 5.0 문서 안에 남은 시각을 모아 타임라인으로 정리 (브라우저/Node 공용).
 * hwp_timeline.py 와 같은 규칙. 두 결과의 일치는 tests/test_timeline.py 가 확인한다.
 * 근거: 박세율, 「HWP 파일의 포렌식 아티펙트 연구」(고려대 석사논문, 2021). 원리만 참고한 독자 구현. */
(function (root) {
  "use strict";
  const Ole = typeof module !== "undefined" && module.exports ? require("./hwp_ole.js") : root.HwpOle;
  const SEC = 10000000n, TICK = 1000000n, KST = 9 * 3600000, EPOCH = 11644473600000;
  const WRAP = 0x40000000, SLACK = 6000, SMALL_ID = 0x10000, GAP = 60n; // 각 값의 뜻은 hwp_timeline.py 참고
  const FIXED_TIMES = new Set(["2000-09-27 13:54:31", "2010-02-09 16:07:18", "2004-11-09 15:23:46", "2004-11-10 00:23:46", "2001-12-12 18:47:23"]);
  const FIXED_TEXT_DATES = new Set(["2000-09-27 13:54:31", "2006-07-17 07:00:00", "2010-02-11 20:38:58", "2011-04-20 22:44:52", "2014-08-22 11:07:34", "2015-01-06 09:00:00", "2017-08-03 16:55:39"]);
  const FIXED_IDS = new Set([0xA4CE6DF0, 0xA45C7D51, 0xAB4C31C4, 0x9BC1F689, 0xBA0994D2]);
  const KINDS = ["문단", "표", "그림·도형", "수식", "필드"];
  const CTRL_KIND = { "tbl ": "표", "gso ": "그림·도형", "eqed": "수식" };
  const HEADER = ["시각(한국시간)", "출처", "내용", "구분", "원시값", "비고"];

  const view = (d) => new DataView(d.buffer, d.byteOffset, d.byteLength);
  const hex = (v, n) => "0x" + v.toString(16).padStart(n, "0");
  const abs = (v) => (v < 0n ? -v : v);
  const u64 = (d, at) => view(d).getBigUint64(at, true);
  function fmt(ft) { // FILETIME(BigInt) → 한국시간 문자열
    if (!(ft > 0n && ft < 2600000000000000000n)) return null;
    return new Date(Number(ft / 10000n) - EPOCH + KST).toISOString().replace("T", " ").replace("Z", "");
  }
  function valid(ft) { const s = fmt(ft); return s !== null && s.slice(0, 4) >= "1990" && s.slice(0, 4) <= "2100"; }
  function fromKst(y, mo, d, h, mi, s) { // 한국시간 → FILETIME. 없는 날짜면 null
    const t = new Date(Date.UTC(y, mo - 1, d, h, mi, s || 0));
    if (t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d || h > 23 || mi > 59 || (s || 0) > 59) return null;
    return BigInt(t.getTime() + EPOCH - KST) * 10000n;
  }
  const clean = (t) => [...t.replace(/[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]+/g, " ").replace(/^ +| +$/g, "")].slice(0, 100).join("");
  function u16(d) { let s = ""; for (let i = 0; i + 1 < d.length; i += 2) s += String.fromCharCode(d[i] | (d[i + 1] << 8)); return s; }
  const span = (s) => s / 86400n + "일 " + s % 86400n / 3600n + "시간 " + s % 3600n / 60n + "분";
  function* records(d) {
    const dv = view(d); let pos = 0;
    while (pos + 4 <= d.length) {
      const head = dv.getUint32(pos, true); let size = head >>> 20; pos += 4;
      if (size === 0xFFF) { if (pos + 4 > d.length) return; size = dv.getUint32(pos, true); pos += 4; }
      if (pos + size > d.length) return;
      yield [head & 0x3FF, d.subarray(pos, pos + size)]; pos += size;
    }
  }

  // streams: HwpOle.readOle 결과(.times·.orphans 포함). inflate: raw deflate 해제 함수
  function build(streams, inflate) {
    const items = [], notes = [], locked = [], map = new Map(streams), none = new Uint8Array(0);
    const get = (p) => map.get(p) || none;
    const add = (ft, source, event, level, raw, note, time) => items.push([ft, { time: time || fmt(ft), source, event, level, raw, note: note || "" }]);
    const filetime = (ft, source, event, note) => {
      if (!ft) return;
      if (!valid(ft)) { notes.push(source + "의 '" + event + "' 값이 비정상이라 제외함: " + (fmt(ft) || hex(ft, 16))); return; }
      const fixed = FIXED_TIMES.has(fmt(ft).slice(0, 19));
      if (fixed) note = "서식 파일·편집기의 고정값으로, 실제 작성 시각이 아님" + (note ? "; " + note : "");
      add(ft, source, event, fixed ? "고정값" : "기록값", hex(ft, 16), note);
    };
    const header = get("FileHeader"), packed = header.length >= 40 && header[36] & 1;
    const body = (path) => {
      const d = get(path), n = d.length;
      if (n > 16 && d[n - 8] === 0x38 && d[n - 7] === 0xa4 && d[n - 6] === 0xce && d[n - 5] === 0x59) { locked.push(path); return none; }
      if (!packed || !n) return d;
      try { const v = inflate(d); if (v) return v; } catch (_) { /* 아래에서 보고 */ }
      notes.push(path + " 압축을 풀지 못해 제외함"); return none;
    };

    // 1) 저장소 시각
    const times = {}; for (const p of Object.keys(streams.times || {})) times[p] = [u64(streams.times[p], 0), u64(streams.times[p], 8)];
    for (const p of Object.keys(times).sort()) {
      const name = p || "Root Entry";
      filetime(times[p][0], "저장소", name + " 생성");
      filetime(times[p][1], "저장소", p ? name + " 수정" : "최종 저장(Root Entry 수정)");
    }
    const saved = times[""] ? times[""][1] : 0n;

    // 2) 요약정보
    const props = Ole.summaryProps(get("\x05HwpSummaryInformation"));
    const text = (p) => (props[p] instanceof Uint8Array ? clean(u16(props[p])) : ""), stamp = (p) => (typeof props[p] === "bigint" ? props[p] : 0n);
    const modified = stamp(13);
    filetime(stamp(12), "요약정보", "문서 생성", text(4) && "지은이: " + text(4));
    filetime(modified, "요약정보", "마지막 저장", text(8) && "마지막 저장한 사람: " + text(8));
    filetime(stamp(11), "요약정보", "마지막 출력");
    let m = /([0-9]{4})년 *([0-9]{1,2})월 *([0-9]{1,2})일[^0-9]*?(오전|오후) *([0-9]{1,2}):([0-9]{2}):([0-9]{2})/.exec(text(20));
    if (m && +m[5] <= 12) {
      const ft = fromKst(+m[1], +m[2], +m[3], +m[5] % 12 + (m[4] === "오후" ? 12 : 0), +m[6], +m[7]);
      if (ft && valid(ft)) {
        const fixed = FIXED_TEXT_DATES.has(fmt(ft).slice(0, 19));
        add(ft, "요약정보", "문서 날짜 문자열", fixed ? "고정값" : "기록값", m[0], fixed ? "서식 파일의 고정값으로, 실제 작성 시각이 아님" : "한국시간으로 간주");
      }
    }
    const base = valid(saved) ? saved : valid(modified) ? modified : 0n;

    // 3) 미리보기 임시파일 이름: 스레드 번호 8자리 + MS-DOS 시각 4자리(UTC, 2초 단위)
    m = /prv([0-9a-f]{8})([0-9a-f]{4})\./i.exec(u16(get("DocOptions/_LinkDoc")));
    if (m && base) {
      const v = parseInt(m[2], 16), h = v >> 11, mi = (v >> 5) & 63, s = (v & 31) * 2, day = 86400n * SEC;
      if (h < 24 && mi < 60 && s < 60) {
        let ft = base / day * day + BigInt(h * 3600 + mi * 60 + s) * SEC;
        if (ft > base + BigInt(SLACK) * TICK) ft -= day;
        add(ft, "미리보기 경로", "마지막 편집 실행에서 처음 저장한 무렵", "추정", m[0].slice(0, -1).toLowerCase(), "시각만 기록되어 날짜는 최종 저장 시각에서 추정; 저장할 때마다 2초씩 늘어남");
      }
    }

    // 4) 본문: 개체번호와 메모
    const ids = new Map(), fixedIds = new Set(); let small = 0;
    const sections = [...map.keys()].filter((p) => /^BodyText\/Section[0-9]+$/.test(p)).sort((a, b) => a.slice(16) - b.slice(16));
    for (const path of sections) for (const [tag, rec] of records(body(path))) {
      const dv = view(rec); let kind = null, iid = 0;
      if (tag === 66 && rec.length >= 22) {
        kind = "문단"; iid = dv.getUint32(18, true);
        if (FIXED_IDS.has(iid)) { fixedIds.add(hex(iid, 8)); continue; }
      } else if (tag === 71 && rec.length >= 4) {
        const ctrl = String.fromCharCode(rec[3], rec[2], rec[1], rec[0]);
        if (CTRL_KIND[ctrl] && rec.length >= 40) { kind = CTRL_KIND[ctrl]; iid = dv.getUint32(36, true); }
        else if (ctrl[0] === "%" && rec.length >= 11) {
          const end = 11 + 2 * dv.getUint16(9, true);
          const c = /^MEMO\/[^/]*\/[^/]*\/([0-9]{1,10})\/([0-9]{1,10})\/([^/]*)\//.exec(u16(rec.subarray(11, end)));
          if (c) filetime((BigInt(c[2]) << 32n) | BigInt(c[1]), "메모", "메모 작성: " + (clean(c[3]) || "작성자 없음"));
          if (rec.length >= end + 4) { kind = "필드"; iid = dv.getUint32(end, true); }
        }
      }
      const low = iid % WRAP;
      if (!low) continue;
      if (low < SMALL_ID) small++; else if (!ids.has(iid)) ids.set(iid, kind);
    }
    if (fixedIds.size) notes.push("한글 서식의 고정 문단번호라 시각으로 풀지 않음: " + [...fixedIds].sort().join(", "));
    if (small) notes.push("시각이 아닌 일련번호로 보이는 개체번호 " + small + "개를 제외함");
    if (ids.size && !base) notes.push("기준이 될 최종 저장 시각이 없어 개체번호 " + ids.size + "개를 시각으로 풀지 못함");
    else if (ids.size) {
      const limit = Number(base / TICK) + SLACK, groups = [];
      const ticks = [...ids].map(([iid, kind]) => { const t = Math.floor(limit / WRAP) * WRAP + iid % WRAP; return [t <= limit ? t : t - WRAP, iid, kind]; });
      ticks.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
      for (const t of ticks) { const g = groups[groups.length - 1]; if (!g || t[0] - g[g.length - 1][0] > SLACK) groups.push([t]); else g.push(t); }
      for (const g of groups) {
        const count = KINDS.map((k) => [k, g.filter((t) => t[2] === k).length]).filter((x) => x[1]).map((x) => x.join(" ")).join(", ");
        add(BigInt(g[0][0]) * TICK, "개체번호", "개체 " + g.length + "개(" + count + ")를 만든 편집 실행", "추정",
          hex(g[0][1], 8) + (g.length > 1 ? "~" + hex(g[g.length - 1][1], 8) : ""), "한 주기 전이면 " + fmt(BigInt(g[0][0] - WRAP) * TICK).slice(0, 19));
      }
    }

    // 5) 변경 추적(DocInfo)
    const names = [], changes = new Map();
    for (const [tag, rec] of records(body("DocInfo"))) {
      const dv = view(rec);
      if (tag === 97 && rec.length >= 4) names.push(clean(u16(rec.subarray(4, 4 + 2 * dv.getUint32(0, true)))));
      else if (tag === 96 && rec.length >= 18) {
        const w = [4, 6, 8, 10, 12].map((o) => dv.getUint16(o, true)), who = dv.getUint32(14, true);
        const ft = w[0] >= 1990 ? fromKst(...w) : null;
        if (!ft || !valid(ft)) continue;
        const key = ft + "/" + who;
        if (!changes.has(key)) changes.set(key, { ft, who, n: 0, raw: [...rec.subarray(0, 18)].map((b) => b.toString(16).padStart(2, "0")).join("") });
        changes.get(key).n++;
      }
    }
    for (const c of changes.values()) add(c.ft, "변경 추적", "변경 " + c.n + "건(검토자ID " + c.who + ")", "기록값", c.raw, "분 단위 기록; 시간대는 확인되지 않아 기록값 그대로 표시", fmt(c.ft).slice(0, 16));
    if (names.length) notes.push("변경 추적 검토자(기록 순서): " + names.join(", ") + ". 검토자ID가 0부터인지 1부터인지 확인되지 않아 이름과 연결하지 않음");

    // 6) 배포용 문서: 난수 씨앗이 설정 당시의 time() 값
    const vt = get("ViewText/Section0");
    if (vt.length >= 8 && (view(vt).getUint32(0, true) & 0x3FF) === 28) {
      const seed = view(vt).getUint32(4, true), ft = BigInt(seed + 11644473600) * SEC;
      if (seed && valid(ft)) add(ft, "배포용 문서", "배포용 문서로 설정", "추정", hex(seed, 8), "난수 씨앗을 시각으로 해석");
    }

    // 7) 미할당 영역에 남은 이전 디렉터리 항목
    for (const [name, raw, at] of streams.orphans || []) for (const [ft, what] of [[u64(raw, 0), "생성"], [u64(raw, 8), "수정"]])
      if (valid(ft)) add(ft, "미할당 영역", "이전 " + name + " 항목의 " + what + " 시각", "기록값", hex(ft, 16), "파일 위치 0x" + at.toString(16) + "; 과거 저장의 흔적일 수 있음");

    // 점검
    if (locked.length) notes.push("암호가 해제되지 않아 본문의 개체번호·메모·변경 추적은 포함하지 않음");
    if (valid(saved) && valid(modified) && abs(saved - modified) >= GAP * SEC)
      notes.push("최종 저장 시각이 Root Entry와 요약정보에서 " + span(abs(saved - modified) / SEC) + " 차이 남: 다른 자료와 교차 확인 필요(이것만으로 변조라고 단정할 수 없음)");
    const media = times.BinData ? times.BinData[1] : 0n;
    if (valid(saved) && valid(media) && saved - media >= GAP * SEC)
      notes.push("BinData 수정이 최종 저장보다 " + span((saved - media) / SEC) + " 앞섬: 그때 그림 등을 넣거나 뺀 별도 편집이 있었을 수 있음");
    if (valid(modified) && modified === stamp(11) && modified % SEC === 0n)
      notes.push("마지막 저장과 출력 시각이 초 단위로 같음: 폴라리스 오피스에서 저장했을 가능성이 있으며, 그 경우 개체번호 추정은 쓸 수 없음");
    notes.push("모든 시각은 작성한 컴퓨터의 시계에 따르며, '추정'은 단독 증거로 쓰지 말고 다른 자료와 교차 확인할 것");
    items.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    return { events: items.map((x) => x[1]), notes };
  }

  // rep: build 결과 + file(이름)·sha256
  function toCsv(rep) {
    const rows = [HEADER].concat(rep.events.map((e) => [e.time, e.source, e.event, e.level, e.raw, e.note]), rep.notes.map((n) => ["", "점검", n, "", "", ""]),
      [["", "파일", "이름: " + clean(rep.file), "", "SHA-256: " + rep.sha256, ""]]);
    const cell = (v) => (/[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v);
    return "\ufeff" + rows.map((r) => r.map(cell).join(",") + "\r\n").join("");
  }

  const api = { build, toCsv };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HwpTimeline = api;
})(typeof window !== "undefined" ? window : globalThis);
