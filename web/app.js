/* HWPX 열기암호 복구 — 업로드 자동해제 + 광역 탐색 + 예상시간 안내 (로컬 전용) */
"use strict";
(function () {
  const NS = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
  const WC = !!(self.crypto && self.crypto.subtle);

  // ---------- bytes/base64 ----------
  function b64ToU8(b) { const bin = atob(b); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; }
  function u8ToB64(u) { let s = ""; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }

  // ---------- crypto-js helpers (fallback + 출력 복호화) ----------
  const cjB64WA = (b) => CryptoJS.enc.Base64.parse(b);
  const cjU8WA = (u) => CryptoJS.lib.WordArray.create(u);
  function cjWAtoU8(wa) { const h = wa.toString(CryptoJS.enc.Hex); const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; }
  function cjDecrypt(ctU8, pw, e) {
    const dk = CryptoJS.PBKDF2(CryptoJS.SHA256(CryptoJS.enc.Utf8.parse(pw)), cjB64WA(e.salt), { keySize: e.ks / 4, iterations: e.it, hasher: CryptoJS.algo.SHA1 });
    return cjWAtoU8(CryptoJS.AES.decrypt({ ciphertext: cjU8WA(ctU8) }, dk, { iv: cjB64WA(e.iv), mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.NoPadding }));
  }
  function cjVerify(pw, e) { let d; try { d = cjDecrypt(e.ct, pw, e); } catch (_) { return false; } let inf; try { inf = pako.inflateRaw(d); } catch (_) { return false; } return CryptoJS.SHA256(cjU8WA(inf.slice(0, 1024))).toString(CryptoJS.enc.Base64) === e.checksum; }

  // ---------- WebCrypto verify (빠름) ----------
  const te = new TextEncoder();
  async function wcVerify(pw, e) {
    try {
      const start = await crypto.subtle.digest("SHA-256", te.encode(pw));
      const km = await crypto.subtle.importKey("raw", start, { name: "PBKDF2" }, false, ["deriveBits"]);
      const dkBuf = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: e.saltU8, iterations: e.it, hash: "SHA-1" }, km, e.ks * 8);
      const cbc = new aesjs.ModeOfOperation.cbc(new Uint8Array(dkBuf), e.ivU8);
      const pt = cbc.decrypt(e.ct);
      const inf = pako.inflateRaw(pt);
      const h = await crypto.subtle.digest("SHA-256", inf.slice(0, 1024));
      return u8ToB64(new Uint8Array(h)) === e.checksum;
    } catch (_) { return false; }
  }
  const verifyAsync = WC ? wcVerify : (pw, e) => Promise.resolve(cjVerify(pw, e));

  // .hwp / .hwpx 공통 검증·판별
  function recVerify(rec, pw) { return rec.kind === "hwp" ? Promise.resolve(HwpCrypto.verify(pw, rec.hwp.ve)) : verifyAsync(pw, rec.ve); }
  function isLockable(r) { return !!(r.entries || r.kind === "hwp"); }

  // ---------- manifest ----------
  function parseManifest(xmlStr) {
    const doc = new DOMParser().parseFromString(xmlStr, "application/xml");
    const entries = {}; const fes = doc.getElementsByTagNameNS(NS, "file-entry");
    for (let i = 0; i < fes.length; i++) {
      const fe = fes[i]; const fp = fe.getAttribute("full-path");
      const ed = fe.getElementsByTagNameNS(NS, "encryption-data")[0]; if (!fp || !ed) continue;
      const alg = ed.getElementsByTagNameNS(NS, "algorithm")[0]; const kd = ed.getElementsByTagNameNS(NS, "key-derivation")[0];
      if (!alg || !kd) continue;
      entries[fp] = { checksum: ed.getAttribute("checksum"), iv: alg.getAttribute("initialisation-vector"),
        salt: kd.getAttribute("salt"), it: parseInt(kd.getAttribute("iteration-count"), 10), ks: parseInt(kd.getAttribute("key-size"), 10) };
    }
    return entries;
  }

  // ---------- 문자셋 ----------
  const D = "0123456789", LO = "abcdefghijklmnopqrstuvwxyz", UP = LO.toUpperCase(), SP = "!@#$%^&*()-_=+.,?";
  const FULL = LO + UP + D + SP;

  // ---------- 생성기 ----------
  function* genList(arr) { for (const v of arr) if (v) yield v; }
  function* genBrute(chars, lo, hi) { for (let L = lo; L <= hi; L++) { if (L === 0) { yield ""; continue; } const idx = new Array(L).fill(0); while (true) { yield idx.map((j) => chars[j]).join(""); let k = L - 1; while (k >= 0) { if (++idx[k] < chars.length) break; idx[k] = 0; k--; } if (k < 0) break; } } }
  function* genDates() {
    const p2 = (n) => String(n).padStart(2, "0");
    const sufs = [""].concat("!@#$%^&*~.".split(""));   // 날짜+특수 1개(예: 850821!)
    for (let y = 1945; y <= 2035; y++) for (let m = 1; m <= 12; m++) for (let d = 1; d <= 31; d++) { const b = "" + y + p2(m) + p2(d); for (const s of sufs) yield b + s; }
    for (let y = 0; y <= 99; y++) for (let m = 1; m <= 12; m++) for (let d = 1; d <= 31; d++) { const b = p2(y) + p2(m) + p2(d); for (const s of sufs) yield b + s; }
    for (let m = 1; m <= 12; m++) for (let d = 1; d <= 31; d++) { const b = p2(m) + p2(d); for (const s of sufs) yield b + s; }
  }
  // ---------- 두벌식 한글 자판 → 영문(QWERTY): '전발' -> 'wjsqkf' ----------
  const KO_CHO = ["r","R","s","e","E","f","a","q","Q","t","T","d","w","W","c","z","x","v","g"];
  const KO_JUNG = ["k","o","i","O","j","p","u","P","h","hk","ho","hl","y","n","nj","np","nl","b","m","ml","l"];
  const KO_JONG = ["","r","R","rt","s","sw","sg","e","f","fr","fa","fq","ft","fx","fv","fg","a","q","qt","t","T","d","w","c","z","x","v","g"];
  // 호환 자모(U+3131~U+3163) 낱자모 → 키 (ㄱ=r, ㅏ=k, ㄳ=rt, ㅘ=hk …)
  const KO_COMPAT = ("r R rt s sw sg e E f fr fa fq ft fx fv fg a q Q qt t T d w W c z x v g " +
                     "k o i O j p u P h hk ho hl y n nj np nl b m ml l").split(" ");
  function hangulToQwerty(s) {
    s = s.normalize("NFC");   // macOS 조합형(NFD) 한글 → 완성형(NFC)
    let out = "";
    for (const ch of s) {
      const o = ch.codePointAt(0);
      if (o >= 0xAC00 && o <= 0xD7A3) {
        const idx = o - 0xAC00, jong = idx % 28, jung = Math.floor(idx / 28) % 21, cho = Math.floor(idx / 28 / 21);
        out += KO_CHO[cho] + KO_JUNG[jung] + KO_JONG[jong];
      } else if (o >= 0x3131 && o <= 0x3163) {
        out += KO_COMPAT[o - 0x3131];
      } else out += ch;
    }
    return out;
  }
  function hasHangul(s) { s = s.normalize("NFC"); for (const c of s) { const o = c.codePointAt(0); if ((o >= 0xAC00 && o <= 0xD7A3) || (o >= 0x3131 && o <= 0x3163)) return true; } return false; }

  // ---------- 후보 단어 + 비밀번호 패턴 엔진 ----------
  const p2x = (n) => String(n).padStart(2, "0");
  const PSPEC = ["!", "@", "#", ".", "*", "~", "$", "&"];
  const PLIGHT = ["", "!", "@", "#", ".", "1", "2", "3", "123", "1234", "12", "00", "01", "007", "!@#", "2023", "2024", "2025", "2026", "2027", "!!"];
  // 특수문자 1~2개 조합 (한글 2~3자 + !@#$ 등 패턴)
  const SPEC_SET = "!@#$%^&*~.".split("");
  const SPEC_SINGLE = SPEC_SET.slice();
  const SPEC_PAIRS = SPEC_SET.flatMap((a) => SPEC_SET.map((b) => a + b));
  const SPEC_COMBOS = SPEC_SINGLE.concat(SPEC_PAIRS);
  // 숫자 + 특수문자 (예: 89610!, 0821!, !1234, 1234!@) — 자동모드 흔한 유형
  function* pNumSpec() {
    for (const num of genBrute("0123456789", 1, 6)) for (const s of SPEC_SINGLE) yield num + s;
    for (const num of genBrute("0123456789", 1, 4)) { for (const s of SPEC_PAIRS) yield num + s; for (const s of SPEC_SINGLE) yield s + num; }
  }
  function cNumSpec() { let d16 = 0, d14 = 0; for (let L = 1; L <= 6; L++) d16 += Math.pow(10, L); for (let L = 1; L <= 4; L++) d14 += Math.pow(10, L); return d16 * SPEC_SINGLE.length + d14 * (SPEC_PAIRS.length + SPEC_SINGLE.length); }
  function capVariants(w) { const o = [w, w.toLowerCase(), w.toUpperCase(), w.charAt(0).toUpperCase() + w.slice(1)]; return o; }
  function leetOf(w) { return w.replace(/[aeiostAEIOST]/g, (c) => ({ a: "4", e: "3", i: "1", o: "0", s: "5", t: "7", A: "4", E: "3", I: "1", O: "0", S: "5", T: "7" }[c])); }
  function baseWords(words, withLeet) {
    const seen = new Set(), out = [];
    for (const w0 of words) {
      if (!w0) continue;
      let variants = capVariants(w0); const lt = leetOf(w0); if (withLeet && lt !== w0) variants.push(lt);
      if (hasHangul(w0)) variants = variants.concat(capVariants(hangulToQwerty(w0))); // 두벌식 영문
      for (const b of variants) if (b && !seen.has(b)) { seen.add(b); out.push(b); }
    }
    return out;
  }
  // 로그온명·문서 날짜 전용 소량 후보 (파이썬 gen_doc_meta 와 동일 구성)
  function docMetaCandidates(users, dates) {
    const out = new Set(), B = baseWords(users, true), F = [...new Set(dates.flatMap((d) => [d, d.slice(2), d.slice(4), d.slice(0, 4)]))];
    for (const b of B) for (const s of PLIGHT.concat(SPEC_COMBOS)) out.add(b + s);
    for (const f of F) for (const s of [""].concat(SPEC_SINGLE)) out.add(f + s);
    for (const b of B) for (const f of F) { out.add(b + f); for (const s of SPEC_SINGLE) out.add(b + f + s); out.add(f + b); }
    return [...out];
  }
  function docMetaPhases(rec) {
    const c = rec.hwp ? docMetaCandidates(rec.hwp.meta.users, rec.hwp.meta.dates) : [];
    return c.length ? [{ label: "문서 정보(로그온명·생성/수정일)", g: () => genList(c), n: c.length }] : [];
  }
  function* pSpec(B) { for (const b of B) for (const s of SPEC_COMBOS) yield b + s; }
  // 한글+숫자+특수 혼합: 1~4자리 숫자, 자리 순서 3종(우선순위: KNS→SKN→NKS)
  const KO_MIX_ORDERS = [["K","N","S"],["S","K","N"],["N","K","S"]];
  function* digits1to4() { for (let L = 1; L <= 4; L++) { const hi = Math.pow(10, L); for (let n = 0; n < hi; n++) yield String(n).padStart(L, "0"); } }
  function koMixBases(words) { const seen = new Set(), out = []; for (const w0 of words) { if (!w0) continue; const q = hasHangul(w0) ? hangulToQwerty(w0) : w0; for (const b of [q, q.charAt(0).toUpperCase() + q.slice(1)]) if (b && !seen.has(b)) { seen.add(b); out.push(b); } } return out; }
  function* pKoMix(words) { const KB = koMixBases(words); for (const o of KO_MIX_ORDERS) for (const b of KB) for (const N of digits1to4()) for (const S of SPEC_COMBOS) { const p = { K: b, N, S }; yield p[o[0]] + p[o[1]] + p[o[2]]; } }
  const koMixCount = (words) => koMixBases(words).length * 11110 * SPEC_COMBOS.length * KO_MIX_ORDERS.length;
  // 패턴별 생성기 (사람이 실제로 많이 쓰는 구조 순서로)
  function* pSuffix(B) { for (const b of B) for (const s of PLIGHT) yield b + s; }
  function* pYear(B) { for (const b of B) for (let y = 1970; y <= 2027; y++) { yield b + y; for (const s of PSPEC) yield b + y + s; } }
  function* pMMDD(B) { for (const b of B) for (let m = 1; m <= 12; m++) for (let d = 1; d <= 31; d++) { const md = p2x(m) + p2x(d); yield b + md; for (const s of PSPEC) yield b + md + s; } }
  function* pNum4(B) { for (const b of B) for (let n = 0; n < 1e4; n++) { const d = String(n).padStart(4, "0"); yield b + d; yield b + d + "!"; } }
  function* pNumWord(B) { for (const b of B) { for (let y = 1990; y <= 2027; y++) yield "" + y + b; for (let n = 0; n < 1e4; n++) yield String(n).padStart(4, "0") + b; } }
  function* pYYMMDD(B) { for (const b of B) for (let y = 0; y <= 99; y++) for (let m = 1; m <= 12; m++) for (let d = 1; d <= 31; d++) yield b + p2x(y) + p2x(m) + p2x(d); }
  function* pYYYYMMDD(B) { for (const b of B) for (let y = 1960; y <= 2015; y++) for (let m = 1; m <= 12; m++) for (let d = 1; d <= 31; d++) yield b + "" + y + p2x(m) + p2x(d); }
  function* pTwoWord(B) { for (const a of B) for (const b of B) if (a !== b) { yield a + b; yield a + b + "!"; yield a + b + "1"; yield a + "." + b; } }
  function* pNum6(B) { for (const b of B) for (let n = 0; n < 1e6; n++) yield b + String(n).padStart(6, "0"); }
  function patternPhases(words, label) {
    const B = baseWords(words, true); const nb = B.length || 1; const tag = label ? label + " " : "";
    return [
      { label: tag + "단어+접미", g: () => pSuffix(B), n: nb * PLIGHT.length },
      { label: tag + "단어+특수문자(1~2)", g: () => pSpec(B), n: nb * SPEC_COMBOS.length },
      { label: tag + "단어+연도", g: () => pYear(B), n: nb * 58 * (1 + PSPEC.length) },
      { label: tag + "단어+월일(MMDD)", g: () => pMMDD(B), n: nb * 372 * (1 + PSPEC.length) },
      { label: tag + "단어+4자리숫자", g: () => pNum4(B), n: nb * 1e4 * 2 },
      { label: tag + "숫자/연도+단어", g: () => pNumWord(B), n: nb * (38 + 1e4) },
      { label: tag + "두 단어 조합", g: () => pTwoWord(B), n: nb * nb * 4 },
      { label: tag + "한글+숫자(1~4)+특수(1~2)·자리3종", g: () => pKoMix(words), n: koMixCount(words) },
      { label: tag + "단어+생년월일(YYMMDD)", g: () => pYYMMDD(B), n: nb * 100 * 372 },
      { label: tag + "단어+생년월일(YYYYMMDD)", g: () => pYYYYMMDD(B), n: nb * 56 * 372 },
      { label: tag + "단어+6자리숫자", g: () => pNum6(B), n: nb * 1e6 },
    ];
  }
  // 후보 단어가 없어도 흔한 단어에 패턴을 적용
  const BASE_WORDS = ["password", "admin", "test", "hwp", "hancom", "office", "document", "report", "file", "love", "happy", "samsung", "korea", "qwerty", "abc", "master", "welcome"];

  const cB = (c, lo, hi) => { let n = 0; for (let x = lo; x <= hi; x++) n += Math.pow(c.length, x); return n; };
  const COMMON = ["1234","12345","123456","1234567","12345678","123456789","1234567890","0000","00000000","1111","11111111","123123","112233","121212","102030","135790","159753","147258","000000","111111","999999","654321","password","Password","password1","password!","passw0rd","p@ssw0rd","admin","admin123","admin1234","root","guest","user","test","test123","test1234","Test1234","qwerty","qwerty123","qwertyuiop","asdf","asdf1234","asdf1234!","zxcvbnm","1q2w3e","1q2w3e4r","1q2w3e4r5t","qazwsx","1qaz2wsx","abc123","abc1234","abcd1234","a1234567","letmein","welcome","welcome1","master","secret","iloveyou","hancom","hwp","hwp1234","computer","samsung","naver","kakao","korea","seoul","2020","2021","2022","2023","2024","2025","2026","2027","2024!","2025!","2026!","2027!","aaaa","aaaaaa","aaaaaaaa","a1b2c3d4","qwer1234","changeme","default","office","document","report","unlock","1111111","a123456789","1q2w3e4r5t6y","qwerty1234","123qwe","asd123","7777777","123456a","qwe123","test1"];
  // 키보드 워크 (근거: NordPass 2025 한국 순위의 1q2w3e4r·1q2w3e4r5t 등 배열 변형 다수)
  const KEYWALK = ["qwerty","qwertyuiop","qwertyui","qwerasdf","asdfgh","asdfghjkl","asdfjkl","zxcvbn","zxcvbnm","qweasdzxc","qweasd","qazwsx","qazwsxedc","zaq12wsx","zaq1xsw2","1q2w3e","1q2w3e4r","1q2w3e4r5t","1q2w3e4r5t6y","1qaz2wsx","1qaz2wsx3edc","q1w2e3r4","a1s2d3f4","1a2b3c4d","1234qwer","qwer1234","qwer!@#$","!q@w#e$r","1q2w3e4r!","qwert","asdfg","mnbvcxz","poiuytrewq"];
  function* genHiProb() {
    const seen = new Set(); const emit = (x) => { if (x && !seen.has(x)) { seen.add(x); return true; } return false; };
    for (const x of COMMON) if (emit(x)) yield x;
    for (const x of KEYWALK) if (emit(x)) yield x;
    for (const ch of "0123456789") for (let L = 4; L <= 12; L++) { const x = ch.repeat(L); if (emit(x)) yield x; }
    for (const ch of "abcdefghijklmnopqrstuvwxyz") for (let L = 4; L <= 8; L++) { const x = ch.repeat(L); if (emit(x)) yield x; }
    const asc = "0123456789";
    for (let L = 4; L <= 10; L++) for (let s = 0; s <= 10 - L; s++) { const seg = asc.slice(s, s + L); if (emit(seg)) yield seg; const r = seg.split("").reverse().join(""); if (emit(r)) yield r; }
  }
  function cHiProb() { let n = COMMON.length + KEYWALK.length; n += 10 * 9 + 26 * 5; for (let L = 4; L <= 10; L++) n += 2 * (11 - L); return n; }

  // 한글 상용어 (두벌식 영문 모드)
  const KO_COMMON = ["안녕","안녕하세요","사랑","사랑해","사랑해요","비밀","비밀번호","암호","바보","행복","대박","홍길동","대한민국","보안","회사","문서","한글","컴퓨터","사과","하늘","구름","바다","자유","평화","성공","부자","천사","공주","왕자","엄마","아빠","가족","친구","학교","선생님","대통령","전발","발송","기안","결재","보고","공문","인사","총무"];
  function* genKoCommon() {
    const seen = new Set(), suf = PLIGHT.concat(SPEC_COMBOS);
    for (const w of KO_COMMON) { const q = hangulToQwerty(w); for (const b of [q, q.charAt(0).toUpperCase() + q.slice(1)]) for (const s of suf) { const c = b + s; if (!seen.has(c)) { seen.add(c); yield c; } } }
  }
  // 한글 상용어 사전(wordfreq 빈도, 순수 한글 2~4음절) — 힌트 없이도 흔한 한글 암호 커버
  const KO_DICT = (typeof window !== "undefined" && window.KO_DICT) ? window.KO_DICT : [];
  const KO_DICT_SUF = ["", "1", "12", "123", "1234", "12345", "!", "1!", "2!", "00", "01", "123!", "1234!", "2023", "2024", "2025", "2026", "2027"];
  function* genKoDict() {
    const seed = new Set(KO_COMMON);
    for (const w of KO_DICT) {
      if (seed.has(w)) continue;
      const q = hangulToQwerty(w);
      const bases = [q];
      const low = q.toLowerCase(); if (low !== q) bases.push(low);               // Shift 생략형
      const cap = q.charAt(0).toUpperCase() + q.slice(1); if (cap !== q && bases.indexOf(cap) < 0) bases.push(cap); // 대문자 정책형
      for (const b of bases) for (const s of KO_DICT_SUF) yield b + s;
    }
  }
  const koDictCount = () => KO_DICT.length * KO_DICT_SUF.length * 2;  // 대소문자 변형 근사(×2)

  // 자동 탐색 단계 (빠른→느린 순, 각 단계 count 포함)
  function autoPhases() {
    return [
      { label: "고확률(상위 유출·키보드워크·반복/연속)", g: () => genHiProb(), n: cHiProb() },
      { label: "한글 상용어(영문자판)", g: () => genKoCommon(), n: KO_COMMON.length * 2 * (PLIGHT.length + SPEC_COMBOS.length) },
      { label: "한글 상용어 사전(" + KO_DICT.length.toLocaleString() + "개)", g: () => genKoDict(), n: koDictCount() },
      ...patternPhases(BASE_WORDS, "기본단어").slice(0, 5),
      { label: "날짜 패턴(생일 등)+특수", g: () => genDates(), n: (91 * 12 * 31 + 100 * 12 * 31 + 12 * 31) * 11 },
      { label: "숫자 1~6자리", g: () => genBrute(D, 1, 6), n: cB(D, 1, 6) },
      { label: "숫자+특수문자(예: 89610!)", g: () => pNumSpec(), n: cNumSpec() },
      { label: "숫자 7~8자리", g: () => genBrute(D, 7, 8), n: cB(D, 7, 8) },
      { label: "영소문자 1~5자리", g: () => genBrute(LO, 1, 5), n: cB(LO, 1, 5) },
      { label: "영소문+숫자 1~5자리", g: () => genBrute(LO + D, 1, 5), n: cB(LO + D, 1, 5) },
      { label: "숫자 9~10자리", g: () => genBrute(D, 9, 10), n: cB(D, 9, 10) },
      { label: "영소문자 6자리", g: () => genBrute(LO, 6, 6), n: Math.pow(26, 6) },
      { label: "영소문+숫자 6자리", g: () => genBrute(LO + D, 6, 6), n: Math.pow(36, 6) },
      { label: "전체문자 1~6자리", g: () => genBrute(FULL, 1, 6), n: cB(FULL, 1, 6) },
      { label: "전체문자 7자리", g: () => genBrute(FULL, 7, 7), n: Math.pow(FULL.length, 7) },
      { label: "전체문자 8자리", g: () => genBrute(FULL, 8, 8), n: Math.pow(FULL.length, 8) },
    ];
  }

  // ================= 상태 =================
  const files = []; let foundPws = []; let running = false, stopFlag = false, dlNs = undefined, rateEMA = 0;
  async function getDownloads() { if (dlNs !== undefined) return dlNs; try { dlNs = (window.claude && claude.use) ? await claude.use("downloads") : null; } catch (_) { dlNs = null; } return dlNs; }

  function prep(e, ct) { e.ct = ct; e.saltU8 = b64ToU8(e.salt); e.ivU8 = b64ToU8(e.iv); return e; }

  // ================= 파일 로드 → 자동 =================
  async function addFiles(fileList) {
    const autoHints = new Set();
    for (const f of fileList) {
      const name = f.name || "문서";
      const rec = { name, file: f, kind: "hwpx", zip: null, entries: null, vt: null, ve: null, hwp: null, status: "로드중", pw: null };
      files.push(rec); renderList();
      try {
        if (/\.hwp$/i.test(name) && !/\.hwpx$/i.test(name)) {
          try {
            const u = new Uint8Array(await f.arrayBuffer());
            const streams = HwpOle.readOle(u);
            const det = HwpCrypto.detect(streams);
            if (!det || !det.scheme) { rec.status = (det && det.reason) ? det.reason : "암호없음"; renderList(); continue; }
            rec.kind = "hwp";
            rec.hwp = { scheme: det.scheme, streams: streams, ve: HwpCrypto.buildVerify(streams), meta: HwpOle.docMeta(streams) };
            rec.status = "잠김";
            for (const h of fileHints(name)) autoHints.add(h);
            for (const h of summaryHints(streams)) autoHints.add(h);
            for (const h of rec.hwp.meta.users) autoHints.add(h);
            for (const pw of foundPws) { if (HwpCrypto.verify(pw, rec.hwp.ve)) { rec.status = "해제됨"; rec.pw = pw; break; } }
            renderList(); continue;
          } catch (e) { rec.status = "오류(.hwp)"; renderList(); continue; }
        }
        const zip = await JSZip.loadAsync(await f.arrayBuffer());
        const man = zip.file("META-INF/manifest.xml");
        if (!man) { rec.status = "HWPX아님"; renderList(); continue; }
        const entries = parseManifest(await man.async("string")); const keys = Object.keys(entries);
        if (!keys.length) { rec.status = "암호없음"; renderList(); continue; }
        let vt = null, vs = Infinity, vct = null;
        for (const n of keys) { const u = await zip.file(n).async("uint8array"); if (u.length < vs) { vs = u.length; vt = n; vct = u; } }
        rec.zip = zip; rec.entries = entries; rec.vt = vt; rec.ve = prep(entries[vt], vct); rec.status = "잠김";
        for (const h of fileHints(name)) autoHints.add(h);
        for (const pw of foundPws) { if (await verifyAsync(pw, rec.ve)) { rec.status = "해제됨"; rec.pw = pw; break; } }
        renderList();
      } catch (e) { rec.status = "오류"; renderList(); }
    }
    // 파일명·메타데이터에서 뽑은 힌트를 힌트칸에 "병합"한다.
    // 기존 입력(사용자가 적은 것 포함)은 지우지 않고, 아직 없는 힌트만 추가 →
    // 두 번째 파일·재실행에서도 새 파일의 힌트가 반영된다(사용자는 보고 수정 가능).
    const wEl = $("words");
    if (wEl && autoHints.size) {
      const existing = wEl.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
      const seen = new Set(existing.map((s) => s.toLowerCase()));
      const added = [];
      for (const h of autoHints) { if (!seen.has(h.toLowerCase())) { seen.add(h.toLowerCase()); existing.push(h); added.push(h); } }
      if (added.length) {
        wEl.value = existing.join(", ");
        toast("힌트 자동 추출: " + added.slice(0, 8).join(", ") + (added.length > 8 ? " …" : ""), "ok");
      }
    }
    autoRun();
  }

  async function applyPassword(pw) {
    let unlocked = 0;
    for (const r of files) {
      if (!isLockable(r) || r.status === "해제됨") continue;
      if (await recVerify(r, pw)) { r.status = "해제됨"; r.pw = pw; unlocked++; }
    }
    renderList(); return unlocked;
  }

  // ===== 메타데이터 자동 힌트 추출 (파일명 + OLE SummaryInformation) =====
  // 부서·기관명 2글자 약어 생성: 조직 접미사(부·처·청·과·국·실·원·팀·본부·위원회 등)를
  // 뗀 뒤 ①앞 2글자(국세청→국세, 기획재정부→기획) ②두 단어 머리글자 1·3번째(기획재정→기재,
  // 정보통신→정통). 접미사가 있는 토큰에만 적용 → 사람 이름엔 약어 소음이 생기지 않는다.
  const ORG_SUF = ["위원회", "연구원", "사업소", "지원단", "본부", "지부", "학교", "대학", "센터", "부", "처", "청", "과", "국", "실", "원", "팀", "소", "관", "단"];
  function orgAbbrevs(tok) {
    if (!/^[가-힣]{3,}$/.test(tok)) return [];
    let stem = tok;
    for (const s of ORG_SUF) { if (tok.length > s.length && tok.endsWith(s)) { stem = tok.slice(0, tok.length - s.length); break; } }
    if (stem === tok) return [];                       // 접미사 없음 → 약어 생성 안 함
    const r = new Set();
    if (stem.length >= 2) r.add(stem.slice(0, 2));
    if (stem.length >= 3) r.add(stem[0] + stem[2]);
    return [...r].filter((x) => /^[가-힣]{2}$/.test(x));
  }
  function fileHints(name) {
    const base = (name || "").replace(/\.(hwpx?|zip)$/i, "");
    const out = new Set();
    for (const m of base.matchAll(/\d{6,8}/g)) { out.add(m[0]); if (m[0].length === 8) out.add(m[0].slice(2)); } // 날짜(YYYYMMDD→YYMMDD)
    for (const m of base.matchAll(/(?:19|20)\d{2}/g)) out.add(m[0]);         // 연도
    for (const m of base.matchAll(/[가-힣]{2,}/g)) { out.add(m[0]); if (m[0].length === 3) out.add(m[0].slice(1)); for (const a of orgAbbrevs(m[0])) out.add(a); } // 한글 토막(+3음절 성 제외 이름, +기관 2글자 약어)
    for (const m of base.matchAll(/[A-Za-z][A-Za-z0-9]{1,}/g)) out.add(m[0]); // 영문/영숫자 토막
    return [...out];
  }
  // OLE \x05HwpSummaryInformation 에서 작성자·제목 등 문자열(UTF-16LE 런) 추출 — best effort
  function summaryHints(streams) {
    try {
      let s = null; for (const [p, d] of streams) if (/HwpSummaryInformation/.test(p)) { s = d; break; }
      if (!s) return [];
      s = HwpOle.summaryText(s);
      const out = new Set();
      const addTok = (t) => { if (t.length >= 2) out.add(t); if (t.length === 3 && /^[가-힣]{3}$/.test(t)) out.add(t.slice(1)); for (const a of orgAbbrevs(t)) out.add(a); }; // 3음절 성 제외 이름 + 기관 2글자 약어
      // UTF-16LE 한글/ASCII 런 (길이>=2)
      let run = "";
      for (let i = 0; i + 1 < s.length; i += 2) {
        const cp = s[i] | (s[i + 1] << 8);
        const ok = (cp >= 0xAC00 && cp <= 0xD7A3) || (cp >= 0x30 && cp <= 0x7A && !(cp >= 0x3A && cp <= 0x40));
        if (ok) run += String.fromCharCode(cp);
        else { if (run.length >= 2) for (const t of run.split(/[\s,_\-]+/)) addTok(t); run = ""; }
      }
      if (run.length >= 2) for (const t of run.split(/[\s,_\-]+/)) addTok(t);
      return [...out].slice(0, 20);
    } catch (_) { return []; }
  }

  // ================= 탐색 실행 =================
  function hintWords() {
    const el = $("words"); if (!el) return [];
    return el.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  }
  async function autoRun() {
    if (running) return; running = true; stopFlag = false; $("stopBtn").style.display = "inline-block";
    try {
      while (!stopFlag) {
        const t = files.find((r) => isLockable(r) && r.status === "잠김"); if (!t) break;
        // 힌트(후보 단어)가 있으면 그 패턴을 먼저, 없으면 자동 탐색만 — 둘 다 CPU만 사용
        const hw = hintWords();
        const phases = docMetaPhases(t).concat(hw.length ? patternPhases(hw, "") : [], autoPhases());
        const pw = await crackPhases(t, phases);
        if (stopFlag) {
          if (t.status === "찾는중") { t.status = "잠김"; renderList(); }
          toast("탐색이 중지되었습니다.", "");
          break;
        }
        if (pw) { foundPws.push(pw); showFound(pw); const u = await applyPassword(pw); toast("'" + t.name + "' 암호 발견 → 같은 암호로 " + u + "개 해제됨.", "ok"); }
        else { t.status = "자동실패"; renderList(); }
      }
    } finally { running = false; $("stopBtn").style.display = "none"; setBar(0); finalMsg(); updateButtons(); }
  }
  function finalMsg() {
    if (files.some((r) => isLockable(r) && r.status === "잠김")) return;
    const done = files.filter((r) => r.status === "해제됨").length, fail = files.filter((r) => r.status === "자동실패").length;
    if (done) setProg("완료 — " + done + "개 해제" + (fail ? " · " + fail + "개 미발견(힌트/아는 암호 입력 권장)" : "") + ".");
    else if (fail) setProg("자동 탐색으로 못 찾았습니다. 아래에 힌트(이름·단어·날짜) 또는 아는 암호를 넣어보세요.");
  }

  // ===== WASM 멀티코어 워커 풀 (junorouse 전용, 단일스레드 폴백) =====
  const WasmPool = (function () {
    let workers = [], initedVe = null, failed = false;
    function makeWorker() {
      const src = window.JUNO_WORKER_SRC; if (!src) return null;
      const url = URL.createObjectURL(new Blob([src], { type: "text/javascript" }));
      const w = new Worker(url); URL.revokeObjectURL(url); return w;
    }
    function call(w, msg) { return new Promise((res, rej) => { w.onmessage = (ev) => res(ev.data); w.onerror = (e) => rej(e); w.postMessage(msg); }); }
    async function ensure(ve) {
      if (failed) return false;
      if (!ve.ct || ve.ct.length < 16) return false;
      if (typeof Worker === "undefined" || !window.JUNO_WORKER_SRC || !window.JunoWasm || !window.JunoWasm.available) { failed = true; return false; }
      if (!workers.length) {
        const n = Math.max(1, Math.min((navigator.hardwareConcurrency || 4), 8));
        try { for (let i = 0; i < n; i++) { const w = makeWorker(); if (!w) throw 0; workers.push(w); } }
        catch (_) { workers.forEach((w) => w.terminate()); workers = []; failed = true; return false; }
      }
      if (initedVe !== ve) {
        try {
          const mod = window.JunoWasm.module();
          await Promise.all(workers.map((w) => call(w, { init: true, mod: mod, ct: ve.ct, ctfull: ve.ctfull, isDoc: ve.isDoc !== false })));
          initedVe = ve;
        } catch (_) { failed = true; return false; }
      }
      return true;
    }
    async function run(nextBatch, onProg, isStop) {
      let found = null, id = 1;
      async function drive(w) {
        while (!found && !isStop()) {
          const b = nextBatch(); if (!b || !b.length) break;
          let r; try { r = await call(w, { id: id++, batch: b }); } catch (_) { break; }
          onProg(r.count);
          if (r.found) { found = r.found; break; }
        }
      }
      await Promise.all(workers.map(drive));
      return found;
    }
    return { ensure, run, workerCount: () => workers.length };
  })();

  async function crackPhasesPool(rec, phases) {
    const ve = rec.hwp.ve;
    if (!(await WasmPool.ensure(ve))) return undefined;   // 폴백 신호
    rec.status = "찾는중"; renderList(); await _tick();
    const t0 = performance.now(); let tried = 0;
    const totalN = phases.reduce((a, p) => a + (p.n || 0), 0);
    let pi = 0, gen = phases.length ? phases[0].g() : null;
    const BATCH = 3000;
    function nextBatch() {
      if (stopFlag) return null;
      const batch = [];
      while (batch.length < BATCH) {
        if (!gen) return batch.length ? batch : null;
        const nx = gen.next();
        if (nx.done) { pi++; gen = pi < phases.length ? phases[pi].g() : null; continue; }
        batch.push(nx.value);
      }
      return batch;
    }
    const found = await WasmPool.run(nextBatch, (c) => {
      tried += c; const rate = tried / ((performance.now() - t0) / 1000);
      const curPh = phases[Math.min(pi, phases.length - 1)];
      const phInfo = curPh ? " · " + (Math.min(pi, phases.length - 1) + 1) + "/" + phases.length + " " + curPh.label : "";
      setProg("[" + shortName(rec.name) + "] 멀티코어(" + WasmPool.workerCount() + ")" + phInfo + " · " + tried.toLocaleString() + " · " + Math.round(rate) + "/초");
      if (totalN) setBar(Math.min(99, 100 * tried / totalN));
    }, () => stopFlag);
    return found;
  }

  const _tick = () => new Promise((r) => setTimeout(r, 0));
  async function crackPhases(rec, phases) {
    // junorouse + 워커 풀 가능 시 멀티코어 병렬 (실패하면 단일스레드로 폴백)
    if (rec.kind === "hwp" && rec.hwp && rec.hwp.scheme === "junorouse") {
      try { const r = await crackPhasesPool(rec, phases); if (r !== undefined) return r; } catch (_) {}
    }
    // .hwp 는 순수 JS 동기 연산(메인스레드) → 배치를 작게 하고 매 배치마다 이벤트 루프에
    // 양보해 UI 멈춤("응답 없는 페이지")을 방지한다. HWPX 는 WebCrypto 라 비동기.
    const sync = rec.kind === "hwp";
    // junorouse(.hwp) + WASM 가속: C로 대량 선별, 통과분만 JS 확정 (순수 JS 대비 대폭 빠름)
    const wasmJuno = rec.kind === "hwp" && rec.hwp && rec.hwp.scheme === "junorouse" && rec.hwp.ve.ct.length >= 16 && window.JunoWasm && window.JunoWasm.available;
    const BATCH = wasmJuno ? 600 : (sync ? 24 : (WC ? 300 : 60));
    let totalTried = 0; const t0 = performance.now();
    rec.status = "찾는중"; renderList(); await _tick();
    for (let pi = 0; pi < phases.length; pi++) {
      if (stopFlag) return null;
      const ph = phases[pi]; const gen = ph.g(); let inPhase = 0;
      while (true) {
        if (stopFlag) return null;
        const batch = []; let done = false;
        for (let i = 0; i < BATCH; i++) { const nx = gen.next(); if (nx.done) { done = true; break; } batch.push(nx.value); }
        if (batch.length) {
          if (wasmJuno) {
            const surv = window.JunoWasm.scan(batch, rec.hwp.ve.ct);
            for (const s of surv) { if (HwpCrypto.confirmDec(s.pw, s.dec, rec.hwp.ve)) return s.pw; }
          } else {
            const res = await Promise.all(batch.map((pw) => recVerify(rec, pw)));
            const hit = res.indexOf(true); if (hit >= 0) return batch[hit];
          }
          inPhase += batch.length; totalTried += batch.length;
        }
        const dt = (performance.now() - t0) / 1000, rate = dt > 0 ? totalTried / dt : 0;
        rateEMA = rateEMA ? rateEMA * 0.8 + rate * 0.2 : rate;
        setBar(100 * inPhase / ph.n);
        const remain = (ph.n - inPhase) / (rateEMA || 1);
        setProg("[" + shortName(rec.name) + "] " + (pi + 1) + "/" + phases.length + " " + ph.label + " · " + pct(inPhase, ph.n) + " · " + Math.round(rateEMA) + "/초 · 이 단계 남은예상 " + fmtEta(remain) + phaseWarn(ph.n, rateEMA));
        await _tick(); // 매 배치마다 이벤트 루프 양보 → 화면 갱신·중지버튼 반응
        if (done) break;
        if (batch.length === 0) break;
      }
    }
    return null;
  }

  // ================= 다운로드(복호화 출력) =================
  async function buildOneDecrypted(rec) {
    const zip = rec.zip, entries = rec.entries, out = new JSZip();
    const names = Object.keys(zip.files), ordered = names.filter((n) => n === "mimetype").concat(names.filter((n) => n !== "mimetype"));
    for (const n of ordered) {
      const f = zip.files[n]; if (f.dir) continue; let data;
      if (n === "META-INF/manifest.xml") { let m = await f.async("string"); m = m.replace(/<[\w:]*encryption-data[\s\S]*?<\/[\w:]*encryption-data>/g, ""); data = new TextEncoder().encode(m); }
      else if (entries[n]) { const ce = entries[n]; data = pako.inflateRaw(cjDecrypt(await f.async("uint8array"), rec.pw, ce)); }
      else data = await f.async("uint8array");
      out.file(n, data, { compression: n === "mimetype" ? "STORE" : "DEFLATE" });
    }
    return out.generateAsync({ type: "blob", compression: "DEFLATE" });
  }
  async function fileFor(rec) {
    // 복호화된 산출물 1개 → {name, blob}
    if (rec.kind === "hwp") {
      const bytes = HwpCrypto.decryptToBytes(rec.pw, rec.hwp.streams, rec.hwp.scheme);
      return { name: rec.name.replace(/\.hwp$/i, "") + "_복호화.hwp", blob: new Blob([bytes]) };
    }
    const blob = await buildOneDecrypted(rec);
    return { name: rec.name.replace(/\.hwpx$/i, "") + "_복호화.hwpx", blob };
  }
  async function downloadAll() {
    const done = files.filter((r) => r.status === "해제됨"); if (!done.length) { toast("해제된 파일이 없습니다.", "err"); return; }
    toast("복호화 파일 묶는 중...", "");
    if (done.length === 1) {
      const it = await fileFor(done[0]); const dl = await getDownloads();
      if (dl) { const b = new JSZip(); b.file(it.name, it.blob); const z = await b.generateAsync({ type: "blob" }); try { await dl.save({ filename: it.name.replace(/\.hwpx?$/i, "") + ".zip", data: z }); toast("저장 완료.", "ok"); } catch (_) { toast("저장 취소/실패.", "err"); } }
      else { anchor(it.blob, it.name); toast("다운로드 시작.", "ok"); } return;
    }
    const bundle = new JSZip();
    for (const r of done) { const it = await fileFor(r); bundle.file(it.name, it.blob); }
    const outBlob = await bundle.generateAsync({ type: "blob" }), fname = "복호화문서_" + done.length + "개.zip", dl = await getDownloads();
    if (dl) { try { await dl.save({ filename: fname, data: outBlob }); toast("저장 완료 (" + done.length + "개).", "ok"); } catch (_) { toast("저장 취소/실패.", "err"); } }
    else { anchor(outBlob, fname); toast("다운로드 시작 (" + done.length + "개).", "ok"); }
  }
  function anchor(blob, name) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }

  // ================= 타임라인 (.hwp) =================
  let timeline = null; // 화면에 표시 중인 보고서
  async function showTimeline(rec) {
    try {
      const u = new Uint8Array(await rec.file.arrayBuffer());
      let streams = HwpOle.readOle(u);
      if (rec.hwp && rec.status === "해제됨") streams = HwpCrypto.decryptStreams(rec.pw, streams, rec.hwp.scheme);
      const rep = HwpTimeline.build(streams, (d) => pako.inflateRaw(d));
      rep.file = rec.name; rep.sha256 = CryptoJS.SHA256(cjU8WA(u)).toString();
      timeline = rep;
    } catch (e) { toast("타임라인을 만들지 못했습니다: " + (e && e.message || e), "err"); return; }
    $("tlTitle").textContent = "타임라인 · " + timeline.file;
    const fill = (box, tag, list, make) => { box.innerHTML = ""; for (const x of list) { const el = document.createElement(tag); make(el, x); box.appendChild(el); } };
    fill($("tlRows"), "tr", timeline.events, (tr, e) => {
      fill(tr, "td", [e.time, e.level, e.source + " · " + e.event, e.note], (td, v) => { td.textContent = v; });
      tr.title = "원시값 " + e.raw;
    });
    fill($("tlNotes"), "li", timeline.notes.concat("SHA-256 " + timeline.sha256), (li, n) => { li.textContent = n; });
    $("tlWrap").style.display = ""; $("tlWrap").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  async function saveTimeline() {
    const blob = new Blob([HwpTimeline.toCsv(timeline)], { type: "text/csv" }), name = timeline.file.replace(/\.hwp$/i, "") + "_타임라인.csv", dl = await getDownloads();
    if (!dl) { anchor(blob, name); return; }
    try { await dl.save({ filename: name, data: blob }); toast("저장 완료.", "ok"); } catch (_) { toast("저장 취소/실패.", "err"); }
  }

  // ================= UI =================
  const $ = (id) => document.getElementById(id);
  function toast(m, c) { const el = $("status"); el.textContent = m; el.className = "status " + (c || ""); }
  function setProg(t) { $("progText").textContent = t; }
  function setBar(p) { $("bar").style.width = Math.max(0, Math.min(100, p)) + "%"; }
  function shortName(n) { return n.length > 22 ? n.slice(0, 20) + "…" : n; }
  function pct(a, b) { return a.toLocaleString() + "/" + (b > 1e9 ? b.toExponential(1) : Math.round(b).toLocaleString()); }
  function phaseWarn(n, rate) { if (!rate) return ""; const yrs = n / rate / 31557600; return yrs > 1 ? " ⚠ 전체 " + (yrs > 1e6 ? (yrs / 1e6).toExponential(1) + "백만년" : Math.round(yrs).toLocaleString() + "년") + " 규모" : ""; }
  function fmtEta(s) { if (!isFinite(s)) return "—"; s = Math.round(s); if (s < 60) return s + "초"; if (s < 3600) return (s / 60 | 0) + "분"; if (s < 86400) return (s / 3600 | 0) + "시간"; const d = s / 86400; if (d < 365) return Math.round(d) + "일"; const y = d / 365; return y > 1e6 ? (y / 1e6).toExponential(1) + "백만년" : Math.round(y).toLocaleString() + "년"; }
  function showFound(pw) { const box = $("foundBox"); box.style.display = "block"; const list = $("foundList"); if ([...list.children].some((c) => c.dataset.pw === pw)) return; const chip = document.createElement("div"); chip.className = "pwchip"; chip.dataset.pw = pw; const s = document.createElement("span"); s.className = "pwtext"; s.textContent = pw; const b = document.createElement("button"); b.className = "mini ghost"; b.textContent = "복사"; b.onclick = () => { navigator.clipboard && navigator.clipboard.writeText(pw); toast("복사됨: " + pw, "ok"); }; chip.appendChild(s); chip.appendChild(b); list.appendChild(chip); }
  const SC = { "해제됨": "ok", "잠김": "lock", "찾는중": "run", "자동실패": "warn", "암호없음": "warn", "열기암호 없음": "warn", "배포용 문서": "warn", "미지원(.hwp)": "warn", "HWPX아님": "err", "오류": "err", "오류(.hwp)": "err", "로드중": "" };
  function renderList() {
    const box = $("fileList"); box.innerHTML = ""; if (!files.length) { $("fileListWrap").style.display = "none"; return; } $("fileListWrap").style.display = "";
    files.forEach((r, i) => {
      const row = document.createElement("div"); row.className = "frow";
      const nm = document.createElement("div"); nm.className = "fname"; nm.textContent = r.name;
      const right = document.createElement("div"); right.className = "fright";
      const st = document.createElement("span"); st.className = "badge " + (SC[r.status] || ""); st.textContent = r.status + (r.status === "해제됨" && r.pw ? " · " + r.pw : ""); right.appendChild(st);
      if (/\.hwp$/i.test(r.name) && !/^오류|로드중/.test(r.status)) { const t = document.createElement("button"); t.className = "mini ghost"; t.textContent = "타임라인"; t.onclick = () => showTimeline(r); right.appendChild(t); }
      const x = document.createElement("button"); x.className = "mini ghost"; x.textContent = "✕"; x.onclick = () => { files.splice(i, 1); renderList(); updateButtons(); }; right.appendChild(x);
      row.appendChild(nm); row.appendChild(right); box.appendChild(row);
    });
    updateButtons();
  }
  function updateButtons() {
    const done = files.filter((r) => r.status === "해제됨").length;
    const btn = $("dlAllBtn"); btn.disabled = !done; btn.textContent = done > 1 ? "복호화 ZIP 다운로드 (" + done + "개)" : "복호화 파일 다운로드"; btn.style.display = done ? "" : "none";
    $("manualWrap").style.display = files.some((r) => isLockable(r) && r.status !== "해제됨") ? "block" : "none";
  }

  window.addEventListener("DOMContentLoaded", function () {
    const fi = $("fileInput"), drop = $("drop");
    fi.addEventListener("change", (e) => { if (e.target.files.length) addFiles([...e.target.files]); fi.value = ""; });
    drop.addEventListener("click", () => fi.click());
    ["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
    drop.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) addFiles([...e.dataTransfer.files]); });
    $("stopBtn").addEventListener("click", () => { stopFlag = true; toast("중지 중...", ""); });
    $("dlAllBtn").addEventListener("click", downloadAll);
    $("tlSave").addEventListener("click", saveTimeline);
    $("tlClose").addEventListener("click", () => { $("tlWrap").style.display = "none"; });
    const applyManual = async () => { const pw = $("pw").value; if (!pw) { toast("암호를 입력하세요.", "err"); return; } toast("확인 중...", ""); const u = await applyPassword(pw); if (u) { foundPws.push(pw); showFound(pw); toast(u + "개 파일 해제됨.", "ok"); } else toast("이 암호로 열리는 잠긴 파일이 없습니다.", "err"); updateButtons(); };
    $("manualBtn").addEventListener("click", applyManual);
    $("pw").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); applyManual(); } });
    $("wordsFile").addEventListener("change", async (e) => { const f = e.target.files[0]; if (!f) return; const t = await f.text(); const cur = $("words").value.trim(); $("words").value = (cur ? cur + "\n" : "") + t; toast("후보 단어 파일을 불러왔습니다.", "ok"); });
    $("wordsBtn").addEventListener("click", async () => {
      const words = hintWords();
      if (!words.length) { toast("후보 단어를 입력하세요(예: 이름·부서·사업명).", "err"); return; }
      // 진행 중이면 중지 후 힌트로 재시작
      if (running) { stopFlag = true; toast("현재 탐색을 멈추고 힌트로 다시 시작합니다...", ""); while (running) await _tick(); }
      // 실패/진행 상태 파일을 다시 잠김으로 돌려 힌트 반영 재시도
      let any = false;
      for (const r of files) { if (isLockable(r) && (r.status === "자동실패" || r.status === "찾는중")) r.status = "잠김"; if (isLockable(r) && r.status === "잠김") any = true; }
      if (!any) { toast("힌트를 반영할 잠긴 파일이 없습니다.", "err"); return; }
      renderList();
      toast("후보 단어를 반영해 탐색합니다...", "");
      autoRun(); // 힌트가 있으면 patternPhases 를 먼저 사용 (autoRun 이 자동 반영)
    });
    getDownloads();
    window.HWPX = { parseManifest, hangulToQwerty, verifyAsync, addFiles, applyPassword, patternPhases, baseWords, getFiles: () => files, buildOneDecrypted, WC };
  });
})();
