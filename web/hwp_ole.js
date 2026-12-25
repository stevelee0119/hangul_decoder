/* 최소 OLE2/CFB 읽기·쓰기 (브라우저/Node 공용). HWP 용. */
(function (root) {
  "use strict";
  const SEC = 512, MINI = 64, CUTOFF = 4096;
  const ENDOFCHAIN = 0xFFFFFFFE, FREESECT = 0xFFFFFFFF, FATSECT = 0xFFFFFFFD, NOSTREAM = 0xFFFFFFFF;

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
    // DIFAT (header 109 + extra sectors)
    const fatSecs = [];
    for (let i = 0; i < 109; i++) { const s = u32(76 + i * 4); if (s !== FREESECT && s !== ENDOFCHAIN) fatSecs.push(s); }
    let ds = difatStart;
    while (ds !== ENDOFCHAIN && ds !== FREESECT && fatSecs.length < nFat + 1000) {
      const base = (ds + 1) * SEC;
      for (let i = 0; i < 127; i++) { const s = dv.getUint32(base + i * 4, true); if (s !== FREESECT && s !== ENDOFCHAIN) fatSecs.push(s); }
      ds = dv.getUint32(base + 127 * 4, true);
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
    const seen = new Set();
    function walk(idx, prefix) {
      if (idx === NOSTREAM || idx >= entries.length || idx === 0 || seen.has(idx)) return;
      seen.add(idx);
      const e = entries[idx];
      if (e.type !== 1 && e.type !== 2) return;
      walk(e.left, prefix);
      if (e.type === 2) { const data = e.size >= miniCutoff ? readBig(e.start, e.size) : readSmall(e.start, e.size); streams.push([prefix + e.name, data]); }
      else if (e.type === 1) { walk(e.child, prefix + e.name + "/"); }
      walk(e.right, prefix);
    }
    if (root) walk(root.child, "");
    return streams; // [[path, Uint8Array]]
  }

  // ---------------- WRITER ----------------
  function cfbKey(name) { const u = name.toUpperCase(); const a = []; for (let i = 0; i < u.length; i++) a.push(u.charCodeAt(i)); return { len: u.length, a }; }
  function cmpKey(x, y) { if (x.len !== y.len) return x.len - y.len; for (let i = 0; i < x.len; i++) { if (x.a[i] !== y.a[i]) return x.a[i] - y.a[i]; } return 0; }

  function writeOle(streams) {
    const root = { name: "Root Entry", type: 5, children: [], left: NOSTREAM, right: NOSTREAM, child: NOSTREAM, start: ENDOFCHAIN, size: 0, data: null };
    const nodes = new Map(); nodes.set("", root);
    function getStorage(parts) { const key = parts.join("/"); if (nodes.has(key)) return nodes.get(key); const parent = getStorage(parts.slice(0, -1)); const st = { name: parts[parts.length - 1], type: 1, children: [], left: NOSTREAM, right: NOSTREAM, child: NOSTREAM, start: ENDOFCHAIN, size: 0 }; parent.children.push(st); nodes.set(key, st); return st; }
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
    function computeFatSectors(d) { let nfs = 1; for (;;) { const total = d + nfs; const need = Math.ceil(total / 128); if (need <= nfs) return nfs; nfs = need; } }
    const nFatSec = computeFatSectors(nData);
    if (nFatSec > 109) throw new Error("복호화 결과가 약 6.8MB를 초과합니다(DIFAT 미구현). 복구한 암호로 원본을 직접 여세요.");
    const fatSectorIds = []; for (let i = 0; i < nFatSec; i++) fatSectorIds.push(nData + i);
    for (const sid of fatSectorIds) { while (fat.length <= sid) fat.push(FREESECT); fat[sid] = FATSECT; }
    const total = nData + nFatSec; while (fat.length < total) fat.push(FREESECT); while (fat.length % 128 !== 0) fat.push(FREESECT);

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
      ddv.setUint32(b + 116, (e.start === undefined ? ENDOFCHAIN : e.start) >>> 0, true);
      ddv.setUint32(b + 120, e.size >>> 0, true);
    });
    dataArea.set(dirBytes, dirStart * SEC);
    // fat sectors
    const fatBytes = u32arrToBytes(fat, 0);
    fatSectorIds.forEach((sid, i) => dataArea.set(fatBytes.subarray(i * SEC, i * SEC + SEC), sid * SEC));

    // header
    const header = new Uint8Array(SEC); const hv = new DataView(header.buffer);
    header.set([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    hv.setUint16(24, 0x003E, true); hv.setUint16(26, 0x0003, true); hv.setUint16(28, 0xFFFE, true);
    hv.setUint16(30, 0x0009, true); hv.setUint16(32, 0x0006, true);
    hv.setUint32(44, nFatSec, true); hv.setUint32(48, dirStart, true);
    hv.setUint32(56, CUTOFF, true); hv.setUint32(60, minifatStart >>> 0, true); hv.setUint32(64, nMiniFatSec, true);
    hv.setUint32(68, ENDOFCHAIN, true); hv.setUint32(72, 0, true);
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

  const api = { readOle, writeOle };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HwpOle = api;
})(typeof window !== "undefined" ? window : globalThis);
