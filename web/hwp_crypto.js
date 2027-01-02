/* HWP(.hwp) 열기암호 — PC junorouse(AES-128 1비트 CFB) + 모바일 DES-ECB.
 * 의존: CryptoJS(SHA1, DES), aes-js(AES-ECB), pako(inflateRaw), HwpOle. */
(function (root) {
  "use strict";
  const CryptoJS = root.CryptoJS || (typeof require !== "undefined" && require("crypto-js"));
  const aesjs = root.aesjs || (typeof require !== "undefined" && require("aes-js"));
  const pako = root.pako || (typeof require !== "undefined" && require("pako"));
  const Ole = root.HwpOle || (typeof require !== "undefined" && require("./hwp_ole.js"));
  const MAGIC = [0x38, 0xa4, 0xce, 0x59];

  function u8ToWA(u) { return CryptoJS.lib.WordArray.create(u); }
  function waToU8(wa) { const h = wa.toString(CryptoJS.enc.Hex); const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; }

  // ---- PC junorouse ----
  function deriveJuno(pw) {
    // 비번 latin1 바이트 (코드포인트>255 는 utf-8 폴백)
    let pb = [];
    let ok = true; for (let i = 0; i < pw.length; i++) { const c = pw.charCodeAt(i); if (c > 255) { ok = false; break; } pb.push(c); }
    if (!ok) { pb = Array.from(new TextEncoder().encode(pw)); }
    const buf = new Uint8Array(160);
    for (let i = 0; i < pb.length; i++) { if (i * 2 + 1 >= 160) break; const prev = i ? pb[i - 1] : 0xEC; buf[i * 2] = ((2 * prev) | (prev >> 7)) & 0xff; buf[i * 2 + 1] = pb[i]; }
    const filtered = []; for (const b of buf) if (b !== 0) filtered.push(b);
    const dig = waToU8(CryptoJS.SHA1(u8ToWA(new Uint8Array(filtered))));
    return dig.subarray(0, 16);
  }
  function junoCfbDecrypt(key, data) {
    const ecb = new aesjs.ModeOfOperation.ecb(key);
    const out = new Uint8Array(data.length);
    const reg = new Uint8Array(16);
    for (let off = 0; off < data.length; off += 16) {
      const inp = data.slice(off, off + 16);
      for (let i = 0; i < 128; i++) {
        const o = ecb.encrypt(reg);
        const msb = o[0];
        const bi = i >> 3, bp = i & 7;
        const fb = (inp[bi] >> (7 - bp)) & 1;
        for (let k = 0; k < 15; k++) reg[k] = ((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7);
        reg[15] = ((reg[15] << 1) & 0xff) | (fb & 1);
        inp[bi] ^= (msb & 0x80) >> bp;
      }
      out.set(inp, off);
    }
    return out;
  }

  // 첫 블록(16B) 복호 → deflate 헤더 선별용(out[0..4] 필요: BTYPE 0 LEN/NLEN 검증 포함)
  function junoBlock0(key, ct) {
    const ecb = new aesjs.ModeOfOperation.ecb(key);
    const reg = new Uint8Array(16);
    const inp = ct.slice(0, 16);
    for (let i = 0; i < 128; i++) {
      const o = ecb.encrypt(reg); const msb = o[0]; const bi = i >> 3, bp = i & 7;
      const fb = (inp[bi] >> (7 - bp)) & 1;
      for (let k = 0; k < 15; k++) reg[k] = ((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7);
      reg[15] = ((reg[15] << 1) & 0xff) | (fb & 1);
      inp[bi] ^= (msb & 0x80) >> bp;
    }
    return inp; // 첫 16바이트 평문
  }
  // deflate 첫 바이트(+LEN/NLEN)로 선별: BTYPE 1/2/0 유효 블록만 통과
  function screenOk(blk) {
    const b0 = blk[0], bt = (b0 >> 1) & 3;
    if (bt === 1) return true;
    if (bt === 2) return ((b0 >> 3) & 0x1f) <= 29;
    if (bt === 0) return (b0 >> 3) === 0 && ((blk[1] ^ blk[3]) & 0xff) === 0xff && ((blk[2] ^ blk[4]) & 0xff) === 0xff;
    return false;
  }
  // junorouse 전체 복호(비정렬 payload 대응): 0패딩 후 복호 → 원 길이로 복원 (Python 과 동일)
  function junoDecFull(key, ct) {
    const n = ct.length;
    if (n % 16 === 0) return junoCfbDecrypt(key, ct);
    const padded = new Uint8Array(Math.ceil(n / 16) * 16); padded.set(ct);
    return junoCfbDecrypt(key, padded).subarray(0, n);
  }

  // ---- 모바일 DES ----
  function mobileKey(pw) {
    const pb = new Uint8Array(pw.length * 2); // UTF-16LE
    for (let i = 0; i < pw.length; i++) { const c = pw.charCodeAt(i); pb[i * 2] = c & 0xff; pb[i * 2 + 1] = (c >> 8) & 0xff; }
    const buf = new Uint8Array(8);
    for (let i = 0; i < pb.length; i++) { const idx = i % 7; const v = buf[idx] ^ pb[i]; buf[idx] = ((v << 1) | (v >> 7)) & 0xff; }
    const dest = new Uint8Array(8); let w11 = 0;
    for (let w8 = 0; w8 < 56; w8++) { const bit = (buf[w8 >> 3] >> (7 - (w8 & 7))) & 1; if ((w11 & 7) === 7) w11++; if (bit) dest[w11 >> 3] |= (0x80 >> (w11 & 7)); w11++; }
    return dest;
  }
  function desEcbDecrypt(key8, data) {
    const dec = CryptoJS.DES.decrypt({ ciphertext: u8ToWA(data) }, u8ToWA(key8), { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding });
    return waToU8(dec);
  }

  // ---- 공통 ----
  function getStream(streams, path) { for (const [p, d] of streams) if (p === path) return d; return null; }
  function detect(streams) {
    const fh = getStream(streams, "FileHeader");
    if (!fh) return null;
    const dv = new DataView(fh.buffer, fh.byteOffset, fh.byteLength);
    const flags = dv.getUint32(36, true);
    const ev = dv.getUint32(44, true);
    if (!((flags >> 1) & 1)) return { scheme: null, reason: "열기암호 없음" };
    if ((flags >> 2) & 1) return { scheme: null, reason: "배포용 문서" };
    if (ev !== 0 && ev !== 4) return { scheme: null, reason: "미지원 암호화(EncryptVersion " + ev + ")" };
    return { scheme: ev === 4 ? "junorouse" : "mobile_des", flags: flags };
  }
  function isEnc(d) { return d.length > 16 && d[d.length - 8] === MAGIC[0] && d[d.length - 7] === MAGIC[1] && d[d.length - 6] === MAGIC[2] && d[d.length - 5] === MAGIC[3]; }
  function headOk(inf) { // DocInfo 첫 레코드는 반드시 0x10/level0
    if (inf.length < 4) return false; const h = (inf[0] | (inf[1] << 8) | (inf[2] << 16) | (inf[3] << 24)) >>> 0;
    return (h & 0x3ff) === 0x10 && ((h >>> 10) & 0x3ff) === 0;
  }
  function recordsOk(inf, firstTag) { // 레코드를 끝까지 깨끗이 소비하는지
    const n = inf.length; if (n < 4) return false;
    const h0 = (inf[0] | (inf[1] << 8) | (inf[2] << 16) | (inf[3] << 24)) >>> 0;
    if (firstTag != null && ((h0 & 0x3ff) !== firstTag || ((h0 >>> 10) & 0x3ff) !== 0)) return false;
    let pos = 0, cnt = 0;
    while (pos + 4 <= n) {
      const h = (inf[pos] | (inf[pos + 1] << 8) | (inf[pos + 2] << 16) | (inf[pos + 3] << 24)) >>> 0;
      let sz = (h >>> 20) & 0xfff; pos += 4;
      if (sz === 0xfff) { if (pos + 4 > n) return false; sz = (inf[pos] | (inf[pos + 1] << 8) | (inf[pos + 2] << 16) | (inf[pos + 3] << 24)) >>> 0; pos += 4; }
      pos += sz; cnt++; if (cnt > 20000) return false;
    }
    return cnt >= 2 && pos === n;
  }

  function buildVerify(streams) {
    const det = detect(streams); if (!det || !det.scheme) return det;
    // DocInfo 우선, 암호화 payload 가 128B 미만이면 BodyText/Section0 폴백(파이썬과 동일)
    const di = getStream(streams, "DocInfo");
    let stream = null, isDoc = true;
    if (di && isEnc(di) && di.length - 16 >= 128) { stream = di; isDoc = true; }
    else {
      const bt = getStream(streams, "BodyText/Section0");
      if (bt && isEnc(bt)) { stream = bt; isDoc = false; }
      else if (di && isEnc(di)) { stream = di; isDoc = true; }
    }
    if (!stream) return { scheme: null, reason: "암호화 스트림 없음" };
    const payload = stream.subarray(0, stream.length - 16);
    const align = det.scheme === "junorouse" ? 16 : 8;
    // ctfull: junorouse 는 전체 보존(부분 블록 처리), DES 는 8배수. 고속 ct 만 블록경계로.
    const ctfull = det.scheme === "junorouse"
      ? payload.slice(0)
      : payload.subarray(0, payload.length - (payload.length % align)).slice(0);
    const fastMax = det.scheme === "junorouse" ? 128 : 256;
    const n = Math.min(ctfull.length, fastMax) - (Math.min(ctfull.length, fastMax) % align);
    return { scheme: det.scheme, isDoc: isDoc, ct: ctfull.slice(0, n), ctfull: ctfull };
  }
  function partialInflate(data) {
    // pako 는 잘린 스트림에 예외를 던지므로(파이썬 zlib 과 다름) 부분 출력만 수집
    const inf = new pako.Inflate({ raw: true });
    const chunks = [];
    inf.onData = (c) => chunks.push(c);
    // Z_SYNC_FLUSH(2) 로 가용 입력을 즉시 복원·플러시 (잘린 스트림이어도 부분 출력)
    try { inf.push(data, 2); } catch (_) {}
    let n = 0; for (const c of chunks) n += c.length;
    const o = new Uint8Array(n); let p = 0; for (const c of chunks) { o.set(c, p); p += c.length; }
    return o;
  }
  function decOf(pw, scheme, ct) { return scheme === "junorouse" ? junoCfbDecrypt(deriveJuno(pw), ct) : desEcbDecrypt(mobileKey(pw), ct); }
  function verify(pw, ve) {
    const ft = ve.isDoc === false ? null : 0x10;
    if (ve.scheme === "junorouse") {
      const key = deriveJuno(pw);
      if (ve.ct.length >= 16) {
        // 0차(초저가): 첫 블록 → deflate 헤더 선별(BTYPE 0/1/2 유효 블록)
        if (!screenOk(junoBlock0(key, ve.ct))) return false;
        // 1차(DocInfo 만): 첫 레코드 0x10/level0
        if (ve.isDoc !== false && !headOk(partialInflate(junoCfbDecrypt(key, ve.ct)))) return false;
      }
      // 2차(확정): 전체 레코드 워크 (ctfull 전체, 비정렬 대응)
      return recordsOk(partialInflate(junoDecFull(key, ve.ctfull)), ft);
    }
    if (ve.ct.length > 0) {
      const inf = partialInflate(decOf(pw, ve.scheme, ve.ct));
      if (ve.isDoc !== false && !headOk(inf)) return false;
    }
    const full = partialInflate(decOf(pw, ve.scheme, ve.ctfull));
    return recordsOk(full, ft);
  }

  // 암호화 스트림을 풀고 압축·암호 플래그를 해제한 [[경로, 내용]] (.times·.orphans 유지)
  function decryptStreams(pw, streams, scheme) {
    const align = scheme === "junorouse" ? 16 : 8;
    const key = scheme === "junorouse" ? deriveJuno(pw) : mobileKey(pw);
    const decFn = scheme === "junorouse" ? (d) => junoCfbDecrypt(key, d) : (d) => desEcbDecrypt(key, d);
    const out = [];
    for (const [path, data] of streams) {
      if (isEnc(data)) {
        const payload = data.subarray(0, data.length - 16);
        let raw;
        if (scheme === "junorouse") {
          // 1비트 CFB: 0패딩 후 전체 복호 → 원 길이로 복원 (16정렬 절삭 시 최대 15B 유실 방지)
          const n = payload.length, padded = new Uint8Array(Math.ceil(n / 16) * 16);
          padded.set(payload);
          raw = junoCfbDecrypt(key, padded).subarray(0, n);
        } else {
          raw = decFn(payload.slice(0, payload.length - (payload.length % align)));
        }
        let v; try { v = pako.inflateRaw(raw); } catch (_) { v = raw; }
        out.push([path, v]);
      } else if (path === "FileHeader") {
        const b = data.slice();
        const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
        let flags = dv.getUint32(36, true); flags &= ~0x1; flags &= ~0x2; dv.setUint32(36, flags, true);
        dv.setUint32(44, 0, true);
        out.push([path, b]);
      } else out.push([path, data]);
    }
    out.times = streams.times; out.orphans = streams.orphans;
    return out;
  }

  // 복호화된 무암호 .hwp 바이트 생성 (저장소 시각 보존)
  function decryptToBytes(pw, streams, scheme) { const out = decryptStreams(pw, streams, scheme); return Ole.writeOle(out, out.times); }

  // WASM 선별 통과분 확정: DocInfo 는 dec 로 headOk 선게이트 → 전체 레코드 워크
  function confirmDec(pw, dec, ve) {
    if (ve.isDoc !== false && !headOk(partialInflate(dec))) return false;
    const ft = ve.isDoc === false ? null : 0x10;
    return recordsOk(partialInflate(junoDecFull(deriveJuno(pw), ve.ctfull)), ft);
  }
  const api = { deriveJuno, junoCfbDecrypt, mobileKey, desEcbDecrypt, detect, buildVerify, verify, confirmDec, decryptStreams, decryptToBytes };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HwpCrypto = api;
})(typeof window !== "undefined" ? window : globalThis);
