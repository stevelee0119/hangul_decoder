/* junorouse 병렬 워커 본체 (pako 는 빌드 시 앞에 인라인됨).
 * 메인에서 WASM 모듈 + ct/ctfull/isDoc 로 init → 이후 후보 배치를 받아
 * WASM 선별 + pako 확정(inflate→headOk→decrypt1(ctfull)→recordsOk)까지 자립 수행,
 * 정답만 돌려준다(생존자 대량 전송 없음). */
(function () {
  "use strict";
  var e = null, base = 0, CT = null, CTFULL = null, ISDOC = true;

  function enc(pw) { var ok = true, a = [], i; for (i = 0; i < pw.length; i++) { var c = pw.codePointAt(i); if (c > 0xffff) i++; if (c > 255) { ok = false; break; } a.push(c); } return ok ? Uint8Array.from(a) : new TextEncoder().encode(pw); }
  function partialInflate(data) { var inf = new pako.Inflate({ raw: true }); var ch = []; inf.onData = function (c) { ch.push(c); }; try { inf.push(data, 2); } catch (_) {} var n = 0, i; for (i = 0; i < ch.length; i++) n += ch[i].length; var o = new Uint8Array(n), p = 0; for (i = 0; i < ch.length; i++) { o.set(ch[i], p); p += ch[i].length; } return o; }
  function headOk(inf) { if (inf.length < 4) return false; var h = (inf[0] | (inf[1] << 8) | (inf[2] << 16) | (inf[3] << 24)) >>> 0; return (h & 0x3ff) === 0x10 && ((h >>> 10) & 0x3ff) === 0; }
  function recordsOk(inf, ft) { var n = inf.length; if (n < 4) return false; var h0 = (inf[0] | (inf[1] << 8) | (inf[2] << 16) | (inf[3] << 24)) >>> 0; if (ft != null && ((h0 & 0x3ff) !== ft || ((h0 >>> 10) & 0x3ff) !== 0)) return false; var pos = 0, cnt = 0; while (pos + 4 <= n) { var h = (inf[pos] | (inf[pos + 1] << 8) | (inf[pos + 2] << 16) | (inf[pos + 3] << 24)) >>> 0; var sz = (h >>> 20) & 0xfff; pos += 4; if (sz === 0xfff) { if (pos + 4 > n) return false; sz = (inf[pos] | (inf[pos + 1] << 8) | (inf[pos + 2] << 16) | (inf[pos + 3] << 24)) >>> 0; pos += 4; } pos += sz; cnt++; if (cnt > 20000) return false; } return cnt >= 2 && pos === n; }

  function scanConfirm(passwords) {
    var n = passwords.length, ctLen = CT.length, i;
    var encd = new Array(n), total = 0;
    for (i = 0; i < n; i++) { encd[i] = enc(passwords[i]); total += encd[i].length; }
    var pwPtr = base;
    var offPtr = (pwPtr + total + 15) & ~15;
    var ctPtr = (offPtr + (n + 1) * 4 + 15) & ~15;
    var decPtr = (ctPtr + ctLen + 15) & ~15;
    var flPtr = (decPtr + n * ctLen + 15) & ~15;
    var scratch = (flPtr + n + 15) & ~15;                 // 확정용 스크래치(decrypt1)
    var end = scratch + 128 + CTFULL.length * 2 + 64;     // 한 번에 충분히 확보 → 루프 중 grow 없음(뷰 유지)
    var cur = e.memory.buffer.byteLength; if (cur < end) e.memory.grow(Math.ceil((end - cur) / 65536));
    var mem = new Uint8Array(e.memory.buffer);
    var p = pwPtr; for (i = 0; i < n; i++) { mem.set(encd[i], p); p += encd[i].length; }
    var off = new Int32Array(e.memory.buffer, offPtr, n + 1), acc = 0; for (i = 0; i < n; i++) { off[i] = acc; acc += encd[i].length; } off[n] = acc;
    mem.set(CT, ctPtr);
    e.scan(pwPtr, offPtr, n, ctPtr, ctLen, decPtr, flPtr);
    mem = new Uint8Array(e.memory.buffer);
    var flags = mem.subarray(flPtr, flPtr + n);
    for (i = 0; i < n; i++) {
      if (!flags[i]) continue;
      var dec = mem.subarray(decPtr + i * ctLen, decPtr + i * ctLen + ctLen);
      if (ISDOC && !headOk(partialInflate(dec))) continue;
      // 확정: 전체 ctfull 복호 후 레코드 워크 (grow 없이 미리 확보한 scratch 사용)
      var pb = encd[i]; var pbP = scratch; mem.set(pb, pbP);
      var ctfP = (pbP + pb.length + 15) & ~15; mem.set(CTFULL, ctfP);
      var outP = (ctfP + CTFULL.length + 15) & ~15;
      e.decrypt1(pbP, pb.length, ctfP, CTFULL.length, outP);
      var full = mem.subarray(outP, outP + CTFULL.length);
      if (recordsOk(partialInflate(full), ISDOC ? 0x10 : null)) return passwords[i];
    }
    return null;
  }

  onmessage = function (ev) {
    var m = ev.data;
    if (m.init) {
      var inst = new WebAssembly.Instance(m.mod, {});
      e = inst.exports;
      base = (((e.__heap_base ? e.__heap_base.value : 1024)) + 15) & ~15;
      CT = m.ct; CTFULL = m.ctfull; ISDOC = m.isDoc;
      postMessage({ ready: true });
      return;
    }
    var found = scanConfirm(m.batch);
    postMessage({ id: m.id, found: found, count: m.batch.length });
  };
})();
