/* junorouse 브라우저 가속 (WebAssembly, 소프트웨어 AES-128 + SHA1)
 * 빌드: clang --target=wasm32 -O3 -nostdlib -Wl,--no-entry -Wl,--export-dynamic \
 *        -Wl,--export=scan -Wl,--export=__heap_base -o juno.wasm juno_wasm.c
 * JS 가 후보 비밀번호 바이트를 넘기면, KDF(SHA1)로 키를 만들고 1-bit CFB 로
 * 첫 블록을 복호화해 deflate(동적허프만) 헤더로 선별한다(조기 종료). 통과분만
 * 전체 복호해 dec 에 채우고 flags=1. 순수 JS(aes-js) 대비 대폭 빠름. */
typedef unsigned char u8;
typedef unsigned int u32;

/* -nostdlib: 필수 메모리 루틴 직접 제공 */
void *memset(void *d, int c, unsigned long n) { u8 *p = d; while (n--) *p++ = (u8)c; return d; }
void *memcpy(void *d, const void *s, unsigned long n) { u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }

/* ---------------- AES-128 (encrypt only, software) ---------------- */
static const u8 SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
static const u8 RCON[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

static void key_expand(const u8 key[16], u8 rk[176]) {
    memcpy(rk, key, 16);
    int bytes = 16;
    u8 t[4];
    int rc = 0;
    while (bytes < 176) {
        for (int i = 0; i < 4; i++) t[i] = rk[bytes - 4 + i];
        if (bytes % 16 == 0) {
            u8 tmp = t[0]; t[0] = SBOX[t[1]] ^ RCON[rc++]; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[tmp];
        }
        for (int i = 0; i < 4; i++) { rk[bytes] = rk[bytes - 16] ^ t[i]; bytes++; }
    }
}

static inline u8 xtime(u8 x) { return (u8)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void aes_encrypt(const u8 rk[176], u8 s[16]) {
    for (int i = 0; i < 16; i++) s[i] ^= rk[i];
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
        /* ShiftRows (state is column-major: s[r + 4c]) */
        u8 t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (round != 10) {
            for (int c = 0; c < 4; c++) {
                u8 *col = s + 4 * c;
                u8 a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                u8 h = a0 ^ a1 ^ a2 ^ a3;
                col[0] ^= h ^ xtime(a0 ^ a1);
                col[1] ^= h ^ xtime(a1 ^ a2);
                col[2] ^= h ^ xtime(a2 ^ a3);
                col[3] ^= h ^ xtime(a3 ^ a0);
            }
        }
        for (int i = 0; i < 16; i++) s[i] ^= rk[16 * round + i];
    }
}

/* ---------------- SHA1 ---------------- */
static inline u32 rol(u32 v, int n) { return (v << n) | (v >> (32 - n)); }
static void sha1(const u8 *msg, int len, u8 out[20]) {
    u32 h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    /* 패딩: msg + 0x80 + zeros + 64bit length(bits). 최대 입력이 작아 고정 버퍼 사용. */
    static u8 buf[8192];
    int n = len;
    for (int i = 0; i < n; i++) buf[i] = msg[i];
    buf[n++] = 0x80;
    while (n % 64 != 56) buf[n++] = 0;
    unsigned long bits = (unsigned long)len * 8;
    for (int i = 0; i < 8; i++) buf[n++] = (u8)(bits >> (56 - 8 * i));
    for (int off = 0; off < n; off += 64) {
        u32 w[80];
        for (int i = 0; i < 16; i++)
            w[i] = (buf[off + 4 * i] << 24) | (buf[off + 4 * i + 1] << 16) | (buf[off + 4 * i + 2] << 8) | buf[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        u32 a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            u32 f, k;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            u32 tmp = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    u32 hh[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; i++) { out[4*i]=(u8)(hh[i]>>24); out[4*i+1]=(u8)(hh[i]>>16); out[4*i+2]=(u8)(hh[i]>>8); out[4*i+3]=(u8)hh[i]; }
}

/* ---------------- junorouse KDF (파이썬 _hwp_derive_key 와 동일) ---------------- */
static void derive_key(const u8 *pw, int pwlen, u8 key[16]) {
    u8 buf[160];
    memset(buf, 0, 160);
    for (int i = 0; i < pwlen; i++) {
        if (i * 2 + 1 >= 160) break;
        u8 prev = i ? pw[i - 1] : 0xEC;
        buf[i * 2] = (u8)(((2 * prev) | (prev >> 7)) & 0xff);
        buf[i * 2 + 1] = pw[i];
    }
    u8 filt[160]; int fn = 0;
    for (int i = 0; i < 160; i++) if (buf[i] != 0) filt[fn++] = buf[i];
    u8 dig[20];
    sha1(filt, fn, dig);
    for (int i = 0; i < 16; i++) key[i] = dig[i];
}

/* ---------------- 1-bit CFB 선별(조기 종료) ---------------- */
static int cfb_screen(const u8 key[16], const u8 *ct, u8 *out, int len) {
    u8 rk[176]; key_expand(key, rk);
    u8 reg[16]; memset(reg, 0, 16);
    /* 첫 블록 — deflate 헤더 확정 즉시 조기 판정(out[0]은 AES 8회, LEN/NLEN은 40회). */
    u8 inp[16]; memcpy(inp, ct, 16);
    int btype = -1;
    for (int i = 0; i < 128; i++) {
        u8 o[16]; memcpy(o, reg, 16); aes_encrypt(rk, o);
        u8 msb = o[0];
        int bi = i >> 3, bp = i & 7;
        int fb = (inp[bi] >> (7 - bp)) & 1;
        for (int k = 0; k < 15; k++) reg[k] = (u8)(((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7));
        reg[15] = (u8)(((reg[15] << 1) & 0xff) | (fb & 1));
        inp[bi] ^= (u8)((msb & 0x80) >> bp);
        if (i == 7) {
            u8 b0 = inp[0]; btype = (b0 >> 1) & 3; int hlit = (b0 >> 3) & 0x1f;
            if (btype == 1 || (btype == 2 && hlit <= 29)) { }
            else if (btype == 0 && (b0 >> 3) == 0) { }
            else return 0;
        } else if (i == 15 && btype == 2) {
            if ((inp[1] & 0x1f) > 29) return 0;
        } else if (i == 39 && btype == 0) {
            if (!(((inp[1] ^ inp[3]) & 0xff) == 0xff && ((inp[2] ^ inp[4]) & 0xff) == 0xff)) return 0;
        }
    }
    memcpy(out, inp, 16);
    /* 통과: 나머지 블록 */
    for (int off = 16; off < len; off += 16) {
        memcpy(inp, ct + off, 16);
        for (int i = 0; i < 128; i++) {
            u8 o[16]; memcpy(o, reg, 16); aes_encrypt(rk, o);
            u8 msb = o[0];
            int bi = i >> 3, bp = i & 7;
            int fb = (inp[bi] >> (7 - bp)) & 1;
            for (int k = 0; k < 15; k++) reg[k] = (u8)(((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7));
            reg[15] = (u8)(((reg[15] << 1) & 0xff) | (fb & 1));
            inp[bi] ^= (u8)((msb & 0x80) >> bp);
        }
        memcpy(out + off, inp, 16);
    }
    return 1;
}

/* 단일 후보 키 유도(테스트/확정용): pw → key16 */
__attribute__((visibility("default")))
void derive(const u8 *pw, int pwlen, u8 *key_out) { derive_key(pw, pwlen, key_out); }

/* 무조건 전체 복호(확정용): pw 로 키 유도 후 ct(len) 를 1비트 CFB 로 복호해 out 에 기록.
   비정렬 마지막 블록은 0패딩 후 len 바이트만 출력(파이썬과 동일). */
__attribute__((visibility("default")))
void decrypt1(const u8 *pw, int pwlen, const u8 *ct, int len, u8 *out) {
    u8 key[16]; derive_key(pw, pwlen, key);
    u8 rk[176]; key_expand(key, rk);
    u8 reg[16]; memset(reg, 0, 16);
    for (int off = 0; off < len; off += 16) {
        int blen = len - off; if (blen > 16) blen = 16;
        u8 inp[16]; memset(inp, 0, 16); memcpy(inp, ct + off, blen);
        for (int i = 0; i < 128; i++) {
            u8 o[16]; memcpy(o, reg, 16); aes_encrypt(rk, o);
            u8 msb = o[0]; int bi = i >> 3, bp = i & 7;
            int fb = (inp[bi] >> (7 - bp)) & 1;
            for (int k = 0; k < 15; k++) reg[k] = (u8)(((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7));
            reg[15] = (u8)(((reg[15] << 1) & 0xff) | (fb & 1));
            inp[bi] ^= (u8)((msb & 0x80) >> bp);
        }
        memcpy(out + off, inp, blen);
    }
}

/* 대량 스캔.
 * pw: 후보 바이트 연결, off[n+1]: 각 후보 시작 오프셋, ct: ctLen(16배수),
 * dec: n*ctLen (통과분만 채움), flags: n. 반환: 통과 개수. */
__attribute__((visibility("default")))
int scan(const u8 *pw, const int *off, int n, const u8 *ct, int ctLen, u8 *dec, u8 *flags) {
    int pass = 0;
    for (int i = 0; i < n; i++) {
        u8 key[16];
        derive_key(pw + off[i], off[i + 1] - off[i], key);
        int ok = cfb_screen(key, ct, dec + (long)i * ctLen, ctLen);
        flags[i] = (u8)ok;
        pass += ok;
    }
    return pass;
}
