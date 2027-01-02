/* 최소 OLE2/CFB 읽기·쓰기 (브라우저/Node 공용). HWP 용. */
(function (root) {
  "use strict";
  const SEC = 512, MINI = 64, CUTOFF = 4096;
  const ENDOFCHAIN = 0xFFFFFFFE, FREESECT = 0xFFFFFFFF, FATSECT = 0xFFFFFFFD, DIFSECT = 0xFFFFFFFC, NOSTREAM = 0xFFFFFFFF;

  const STORAGES = new Set(["Root Entry", "BodyText", "BinData", "DocOptions", "Scripts", "XMLTemplate", "DocHistory", "ViewText"]);

  // ---------------- READER ----------------
  function readOle(buf) {
    const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    const dv = new DataView(u.buffer, u.byteOffset, u.byteLength);
    if (dv.getUint32(0, true) !== 0xE011CFD0) throw new Error("not OLE");
    const SEC = 1 << dv.getUint16(30, true); // 섹터 크기(v3=512, v4=4096)
    const u32 = (o) => dv.getUint32(o, true);
    const nFat = u32(44), dirStart = u32(48), miniCutoff = u32(56) || CUTOFF;
    const miniFatStart = u32(60), nMiniFat = u32(64);
    let difatStart = u32(68), nDifat = u32(72);
    // DIFAT (header 109 + extra sectors; 섹터당 (SEC/4 - 1)개 + 마지막 4B 다음 포인터)
    const fatSecs = [];
    for (let i = 0; i < 109; i++) { const s = u32(76 + i * 4); if (s !== FREESECT && s !== ENDOFCHAIN) fatSecs.push(s); }
    const perDifat = (SEC / 4) - 1;
    let ds = difatStart, dGuard = 0;
    while (ds !== ENDOFCHAIN && ds !== FREESECT && fatSecs.length < nFat + 1000 && dGuard++ < nDifat + 64) {
      const base = (ds + 1) * SEC;
      for (let i = 0; i < perDifat; i++) { const s = dv.getUint32(base + i * 4, true); if (s !== FREESECT && s !== ENDOFCHAIN) fatSecs.push(s); }
      ds = dv.getUint32(base + perDifat * 4, true);
    }
    const sector = (id) => u.subarray((id + 1) * SEC, (id + 2) * SEC);
    // FAT
    const fat = new Uint32Array(fatSecs.length * (SEC / 4));
    let fi = 0;
    for (const fs of fatSecs) { const s = sector(fs); for (let i = 0; i < SEC; i += 4) fat[fi++] = s[i] | (s[i + 1] << 8) | (s[i + 2] << 16) | (s[i + 3] << 24); }
    function chain(start) { const out = []; let s = start >>> 0; let guard = 0; while (s !== ENDOFCHAIN && s !== FREESECT && guard++ < fat.length + 4) { out.push(s); s = fat[s] >>> 0; } return out; }
    function readBig(start, size) { const secs = chain(start); const o = new Uint8Array(secs.length * SEC); let p = 0; for (const s of secs) { o.set(sector(s), p); p += SEC; } return o.subarray(0, size); }
    // directory
    const dirBytes = readBig(dirStart, chain(dirStart).length * SEC);
    const ddv = new DataView(dirBytes.buffer, dirBytes.byteOffset, dirBytes.byteLength);
    const nEnt = Math.floor(dirBytes.length / 128);
    const entries = [];
    for (let i = 0; i < nEnt; i++) {
      const b = i * 128; const nmLen = ddv.getUint16(b + 64, true);
      let name = ""; for (let j = 0; j < Math.max(0, nmLen - 2); j += 2) name += String.fromCharCode(ddv.getUint16(b + j, true));
      entries.push({ name, type: dirBytes[b + 66], left: ddv.getUint32(b + 68, true), right: ddv.getUint32(b + 72, true), child: ddv.getUint32(b + 76, true), start: ddv.getUint32(b + 116, true), size: ddv.getUint32(b + 120, true) });
    }
    // mini stream = root(entries[0]) big stream
    const root = entries[0];
    const miniStream = root ? readBig(root.start, root.size) : new Uint8Array(0);
    const miniFat = new Uint32Array(nMiniFat * (SEC / 4));
    if (nMiniFat) { const mb = readBig(miniFatStart, nMiniFat * SEC); for (let i = 0; i < miniFat.length; i++) miniFat[i] = mb[i * 4] | (mb[i * 4 + 1] << 8) | (mb[i * 4 + 2] << 16) | (mb[i * 4 + 3] << 24); }
    function readSmall(start, size) { if (size === 0) return new Uint8Array(0); const o = new Uint8Array(Math.ceil(size / MINI) * MINI); let s = start >>> 0, p = 0, g = 0; while (s !== ENDOFCHAIN && s !== FREESECT && g++ < miniFat.length + 4) { o.set(miniStream.subarray(s * MINI, s * MINI + MINI), p); p += MINI; s = miniFat[s] >>> 0; } return o.subarray(0, size); }
    // walk tree to build paths (방문 가드로 사이클/깨진 포인터 방지)
    const streams = [];
    // 저장소별 생성·수정 시각(FILETIME 16바이트 원본). 키는 경로, 루트는 ''
    const times = {};
    const timesOf = (idx) => dirBytes.slice(idx * 128 + 100, idx * 128 + 116);
    // FAT 에서 쓰이지 않는 섹터에 남은 이전 저장소 항목: [이름, 시각 16바이트, 파일 위치]
    function orphans() {
      const out = [];
      for (let s = 0; (s + 2) * SEC <= u.length; s++) {
        if (s < fat.length && fat[s] !== FREESECT) continue;
        for (let at = (s + 1) * SEC; at < (s + 2) * SEC; at += 128) {
          const n = dv.getUint16(at + 64, true), type = u[at + 66];
          if ((type !== 1 && type !== 5) || n < 4 || n > 64) continue;
          let name = ""; for (let j = 0; j + 1 < n - 2; j += 2) name += String.fromCharCode(dv.getUint16(at + j, true));
          const raw = u.slice(at + 100, at + 116), cur = times[name === "Root Entry" ? "" : name];
          if (STORAGES.has(name) && !(cur && cur.every((b, i) => b === raw[i]))) out.push([name, raw, at]);
        }
      }
      return out;
    }
    const seen = new Set();
    function walk(idx, prefix) {
      if (idx === NOSTREAM || idx >= entries.length || idx === 0 || seen.has(idx)) return;
      seen.add(idx);
      const e = entries[idx];
      if (e.type !== 1 && e.type !== 2) return;
      walk(e.left, prefix);
      if (e.type === 2) { const data = e.size >= miniCutoff ? readBig(e.start, e.size) : readSmall(e.start, e.size); streams.push([prefix + e.name, data]); }
      else if (e.type === 1) { times[prefix + e.name] = timesOf(idx); walk(e.child, prefix + e.name + "/"); }
      walk(e.right, prefix);
    }
    if (root) { times[""] = timesOf(0); walk(root.child, ""); }
    streams.times = times;
    streams.orphans = orphans();
    return streams; // [[path, Uint8Array]]
  }

  // ---------------- WRITER ----------------
  function cfbKey(name) { const u = name.toUpperCase(); const a = []; for (let i = 0; i < u.length; i++) a.push(u.charCodeAt(i)); return { len: u.length, a }; }
  function cmpKey(x, y) { if (x.len !== y.len) return x.len - y.len; for (let i = 0; i < x.len; i++) { if (x.a[i] !== y.a[i]) return x.a[i] - y.a[i]; } return 0; }

  // times: readOle 결과의 times(저장소 시각). 생략하면 0.
  function writeOle(streams, times) {
    const root = { name: "Root Entry", type: 5, children: [], left: NOSTREAM, right: NOSTREAM, child: NOSTREAM, start: ENDOFCHAIN, size: 0, data: null };
    times = times || {}; root.times = times[""];
    const nodes = new Map(); nodes.set("", root);
    function getStorage(parts) { const key = parts.join("/"); if (nodes.has(key)) return nodes.get(key); const parent = getStorage(parts.slice(0, -1)); const st = { name: parts[parts.length - 1], type: 1, children: [], left: NOSTREAM, right: NOSTREAM, child: NOSTREAM, start: ENDOFCHAIN, size: 0, times: times[key] }; parent.children.push(st); nodes.set(key, st); return st; }
    for (const [path, data] of streams) { const parts = path.split("/"); const parent = parts.length > 1 ? getStorage(parts.slice(0, -1)) : root; parent.children.push({ name: parts[parts.length - 1], type: 2, children: [], left: NOSTREAM, right: NOSTREAM, child: NOSTREAM, start: ENDOFCHAIN, size: data.length, data }); }
    const all = [root]; root.idx = 0;
    (function collect(st) { for (const c of st.children) { c.idx = all.length; all.push(c); } for (const c of st.children) if (c.type === 1) collect(c); })(root);

    const big = [], small = [];
    for (const e of all) if (e.type === 2) (e.size < CUTOFF ? small : big).push(e);

    // mini stream + minifat
    let miniData = []; const minifat = [];
    for (const e of small) { const nsec = Math.max(1, Math.ceil(e.size / MINI)); const first = minifat.length; for (let k = 0; k < nsec; k++) minifat.push(k < nsec - 1 ? minifat.length + 1 : ENDOFCHAIN); e.start = e.size > 0 ? first : ENDOFCHAIN; if (e.size === 0) minifat.length = first; const chunk = new Uint8Array(nsec * MINI); chunk.set(e.data); miniData.push(chunk); }
    const miniAll = concat(miniData);
    const minifatBytes = u32arrToBytes(minifat, SEC);
    const nMiniFatSec = minifatBytes.length / SEC;

    const nDir = Math.ceil(all.length / 4);
    const fat = [];
    const payloads = []; // [firstSector, Uint8Array(padded)]
    function alloc(nbytes) { const n = nbytes > 0 ? Math.ceil(nbytes / SEC) : 0; if (!n) return [ENDOFCHAIN, 0]; const first = fat.length; for (let k = 0; k < n; k++) fat.push(k < n - 1 ? fat.length + 1 : ENDOFCHAIN); return [first, n]; }
    for (const e of big) { const [first, n] = alloc(e.size); e.start = first; const pad = new Uint8Array(n * SEC); pad.set(e.data); payloads.push([first, pad]); }
    // mini stream owned by root
    const miniPad = padTo(miniAll, SEC);
    if (miniPad.length > 0) { const [mf, mn] = alloc(miniPad.length); root.start = mf; root.size = miniAll.length; payloads.push([mf, miniPad]); } else { root.start = ENDOFCHAIN; root.size = 0; }
    let minifatStart = ENDOFCHAIN;
    if (nMiniFatSec > 0) { const [mff] = alloc(minifatBytes.length); payloads.push([mff, minifatBytes]); minifatStart = mff; }
    const [dirStart] = alloc(nDir * SEC);

    const nData = fat.length;
    function computeFatDifat(d) {
      let nfs = 1;
      for (;;) {
        const ndf = nfs <= 109 ? 0 : Math.ceil((nfs - 109) / 127);
        const total = d + nfs + ndf;
        const need = Math.ceil(total / 128);
        if (need <= nfs) return [nfs, ndf];
        nfs = need;
      }
    }
    const [nFatSec, nDifatSec] = computeFatDifat(nData);
    const fatSectorIds = []; for (let i = 0; i < nFatSec; i++) fatSectorIds.push(nData + i);
    const difatSectorIds = []; for (let i = 0; i < nDifatSec; i++) difatSectorIds.push(nData + nFatSec + i);
    for (const sid of fatSectorIds) { while (fat.length <= sid) fat.push(FREESECT); fat[sid] = FATSECT; }
    for (const sid of difatSectorIds) { while (fat.length <= sid) fat.push(FREESECT); fat[sid] = DIFSECT; }
    const total = nData + nFatSec + nDifatSec; while (fat.length < total) fat.push(FREESECT); while (fat.length % 128 !== 0) fat.push(FREESECT);

    // dir tree
    for (const st of all) if (st.type === 1 || st.type === 5) st.child = buildTree(st.children);

    const dataArea = new Uint8Array(total * SEC);
    for (const [first, pad] of payloads) dataArea.set(pad, first * SEC);
    // directory bytes
    const dirBytes = new Uint8Array(nDir * SEC);
    const ddv = new DataView(dirBytes.buffer);
    // 모든 슬롯(패딩 포함) 포인터를 NOSTREAM 으로 초기화
    for (let i = 0; i < nDir * 4; i++) { const b = i * 128; ddv.setUint32(b + 68, NOSTREAM, true); ddv.setUint32(b + 72, NOSTREAM, true); ddv.setUint32(b + 76, NOSTREAM, true); }
    all.forEach((e, i) => {
      const b = i * 128; const nm = e.name;
      for (let j = 0; j < nm.length && j < 31; j++) ddv.setUint16(b + j * 2, nm.charCodeAt(j), true);
      ddv.setUint16(b + 64, (Math.min(nm.length, 31) + 1) * 2, true);
      dirBytes[b + 66] = e.type; dirBytes[b + 67] = 1; // black
      ddv.setUint32(b + 68, e.left >>> 0, true); ddv.setUint32(b + 72, e.right >>> 0, true); ddv.setUint32(b + 76, e.child >>> 0, true);
      if (e.times) dirBytes.set(e.times, b + 100);
      ddv.setUint32(b + 116, (e.start === undefined ? ENDOFCHAIN : e.start) >>> 0, true);
      ddv.setUint32(b + 120, e.size >>> 0, true);
    });
    dataArea.set(dirBytes, dirStart * SEC);
    // fat sectors
    const fatBytes = u32arrToBytes(fat, 0);
    fatSectorIds.forEach((sid, i) => dataArea.set(fatBytes.subarray(i * SEC, i * SEC + SEC), sid * SEC));
    // difat sectors (109개 초과 FAT 섹터 ID 체인)
    for (let k = 0; k < nDifatSec; k++) {
      const dsec = new Uint8Array(SEC), dv2 = new DataView(dsec.buffer);
      for (let i = 0; i < 127; i++) {
        const idx = 109 + k * 127 + i;
        dv2.setUint32(i * 4, idx < fatSectorIds.length ? fatSectorIds[idx] : FREESECT, true);
      }
      dv2.setUint32(127 * 4, k + 1 < nDifatSec ? difatSectorIds[k + 1] : ENDOFCHAIN, true);
      dataArea.set(dsec, difatSectorIds[k] * SEC);
    }

    // header
    const header = new Uint8Array(SEC); const hv = new DataView(header.buffer);
    header.set([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    hv.setUint16(24, 0x003E, true); hv.setUint16(26, 0x0003, true); hv.setUint16(28, 0xFFFE, true);
    hv.setUint16(30, 0x0009, true); hv.setUint16(32, 0x0006, true);
    hv.setUint32(44, nFatSec, true); hv.setUint32(48, dirStart, true);
    hv.setUint32(56, CUTOFF, true); hv.setUint32(60, minifatStart >>> 0, true); hv.setUint32(64, nMiniFatSec, true);
    hv.setUint32(68, nDifatSec > 0 ? difatSectorIds[0] : ENDOFCHAIN, true); hv.setUint32(72, nDifatSec, true);
    for (let i = 0; i < 109; i++) hv.setUint32(76 + i * 4, i < fatSectorIds.length ? fatSectorIds[i] : FREESECT, true);

    const out = new Uint8Array(SEC + dataArea.length); out.set(header, 0); out.set(dataArea, SEC); return out;
  }

  function buildTree(children) {
    if (!children.length) return NOSTREAM;
    const s = children.slice().sort((a, b) => cmpKey(cfbKey(a.name), cfbKey(b.name)));
    function build(lo, hi) { if (lo > hi) return NOSTREAM; const mid = (lo + hi) >> 1; const e = s[mid]; e.left = build(lo, mid - 1); e.right = build(mid + 1, hi); return e.idx; }
    return build(0, s.length - 1);
  }
  function concat(arrs) { let n = 0; for (const a of arrs) n += a.length; const o = new Uint8Array(n); let p = 0; for (const a of arrs) { o.set(a, p); p += a.length; } return o; }
  function padTo(u, mult) { const r = u.length % mult; if (r === 0) return u; const o = new Uint8Array(u.length + mult - r); o.set(u); return o; }
  function u32arrToBytes(arr, padMult) { let len = arr.length * 4; if (padMult) len = Math.ceil(len / padMult) * padMult; const o = new Uint8Array(len).fill(padMult ? 0xFF : 0); const dv = new DataView(o.buffer); for (let i = 0; i < arr.length; i++) dv.setUint32(i * 4, arr[i] >>> 0, true); return o; }

  // ---------------- 암호 없이 읽는 문서 정보 (파이썬 _doc_meta 와 동일 규칙) ----------------
  const GENERIC_USERS = new Set(["user", "users", "admin", "administrator", "owner", "guest", "public", "default", "pc", "사용자"]);
  const TEMPLATE_DATES = new Set(["20000927", "20041109", "20041110"]); // 서식 파일의 고정 생성일
  function linkDocUsers(d) { // _LinkDoc 미리보기 임시파일 경로의 윈도우 로그온명
    let text = ""; for (let i = 0; i + 1 < d.length; i += 2) text += String.fromCharCode(d[i] | (d[i + 1] << 8));
    const out = new Set();
    for (const m of text.matchAll(/\\(?:Users|Documents and Settings|DOCUME~\d)\\([^\\/:*?"<>|\x00-\x1f]{1,64})\\/gi)) {
      const name = m[1].replace(/~\d+$/, "").trim();
      if (GENERIC_USERS.has(name.toLowerCase())) continue;
      for (const t of (/\s/.test(name) ? [] : [name]).concat(name.split(/[\s._\-]+/))) { out.add(t); if (/^[가-힣]{3}$/.test(t)) out.add(t.slice(1)); }
    }
    return [...out].filter((t) => t.length >= 2 && !GENERIC_USERS.has(t.toLowerCase()));
  }
  function summaryProps(d) { // [MS-OLEPS] 속성 집합 → {속성ID: FILETIME(BigInt) 또는 UTF-16LE 바이트}
    const dv = new DataView(d.buffer, d.byteOffset, d.byteLength), props = {};
    try {
      const sec = dv.getUint32(44, true), count = Math.min(dv.getUint32(sec + 4, true), 64);
      for (let i = 0; i < count; i++) {
        const pid = dv.getUint32(sec + 8 + i * 8, true), at = sec + dv.getUint32(sec + 12 + i * 8, true);
        const type = dv.getUint32(at, true), low = dv.getUint32(at + 4, true);
        if (type === 0x40) props[pid] = dv.getBigUint64(at + 4, true);
        else if (type === 0x1F) props[pid] = d.subarray(at + 8, at + 8 + 2 * low);
      }
    } catch (e) { if (!(e instanceof RangeError)) throw e; } // 잘린 속성 집합: 읽은 데까지만 사용
    return props;
  }
  function summaryText(d) { // 힌트용 문자열(제목·주제·지은이·키워드·설명·마지막 저장한 사람)만. 해석 실패 시 전체
    const props = summaryProps(d), texts = [2, 3, 4, 5, 6, 8].map((p) => props[p]).filter((v) => v instanceof Uint8Array);
    return texts.length ? concat(texts.flatMap((t) => [t, new Uint8Array(2)])) : d;
  }
  function summaryDates(d) { // 수정일(13)·생성일(12) → 한국시간 YYYYMMDD
    const props = summaryProps(d), found = {};
    for (const pid of [13, 12]) {
      if (typeof props[pid] !== "bigint") continue;
      const day = new Date(Number(props[pid] / 10000n) - 11644473600000 + 9 * 3600000), y = day.getUTCFullYear();
      if (y >= 1990 && y <= 2100) found[pid] = day.toISOString().slice(0, 10).replace(/-/g, "");
    }
    if (TEMPLATE_DATES.has(found[12])) delete found[12];
    return [...new Set([found[13], found[12]].filter(Boolean))];
  }
  function docMeta(streams) {
    const get = (name) => { for (const [p, d] of streams) if (p === name) return d; return null; };
    const link = get("DocOptions/_LinkDoc"), sum = get("\x05HwpSummaryInformation");
    return { users: link ? linkDocUsers(link) : [], dates: sum ? summaryDates(sum) : [] };
  }

  const api = { readOle, writeOle, docMeta, summaryText, summaryProps };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HwpOle = api;
})(typeof window !== "undefined" ? window : globalThis);
