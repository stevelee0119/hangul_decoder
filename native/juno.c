/* junorouse 1-bit CFB (AES-128) — C + AES-NI 가속
 * 빌드: gcc -O3 -march=native -maes -shared -fPIC -o libjuno.so juno.c
 * PC .hwp (EncryptVersion 4) 열기암호 크래킹의 무거운 부분만 담당한다.
 * 키 유도(SHA1)는 파이썬이 하고, 여기서는 CFB 복호화 + 저렴한 deflate 헤더
 * 필터만 수행해 대량 후보를 빠르게 걸러낸다.
 */
#include <stdint.h>
#include <string.h>
#include <wmmintrin.h>
#include <emmintrin.h>

static void aes128_expand(const uint8_t key[16], __m128i rk[11]) {
    __m128i t = _mm_loadu_si128((const __m128i *)key);
    rk[0] = t;
#define STEP(i, rc)                                      \
    {                                                    \
        __m128i k2 = _mm_aeskeygenassist_si128(t, rc);   \
        k2 = _mm_shuffle_epi32(k2, 0xff);                \
        __m128i tt = t;                                  \
        tt = _mm_xor_si128(tt, _mm_slli_si128(tt, 4));   \
        tt = _mm_xor_si128(tt, _mm_slli_si128(tt, 4));   \
        tt = _mm_xor_si128(tt, _mm_slli_si128(tt, 4));   \
        t = _mm_xor_si128(tt, k2);                       \
        rk[i] = t;                                       \
    }
    STEP(1, 0x01) STEP(2, 0x02) STEP(3, 0x04) STEP(4, 0x08) STEP(5, 0x10)
    STEP(6, 0x20) STEP(7, 0x40) STEP(8, 0x80) STEP(9, 0x1b) STEP(10, 0x36)
#undef STEP
}

static inline __m128i aes128_enc(__m128i m, const __m128i rk[11]) {
    m = _mm_xor_si128(m, rk[0]);
    m = _mm_aesenc_si128(m, rk[1]);
    m = _mm_aesenc_si128(m, rk[2]);
    m = _mm_aesenc_si128(m, rk[3]);
    m = _mm_aesenc_si128(m, rk[4]);
    m = _mm_aesenc_si128(m, rk[5]);
    m = _mm_aesenc_si128(m, rk[6]);
    m = _mm_aesenc_si128(m, rk[7]);
    m = _mm_aesenc_si128(m, rk[8]);
    m = _mm_aesenc_si128(m, rk[9]);
    m = _mm_aesenclast_si128(m, rk[10]);
    return m;
}

/* 한 후보: junorouse CFB 로 len(16배수) 바이트 복호화 */
static void juno_cfb(const uint8_t key[16], const uint8_t *ct, uint8_t *out, int len) {
    __m128i rk[11];
    aes128_expand(key, rk);
    uint8_t reg[16];
    memset(reg, 0, 16);
    for (int off = 0; off < len; off += 16) {
        uint8_t inp[16];
        memcpy(inp, ct + off, 16);
        for (int i = 0; i < 128; i++) {
            __m128i o = aes128_enc(_mm_loadu_si128((const __m128i *)reg), rk);
            uint8_t msb = (uint8_t)_mm_cvtsi128_si32(o);
            int bi = i >> 3, bp = i & 7;
            int fb = (inp[bi] >> (7 - bp)) & 1;
            for (int k = 0; k < 15; k++)
                reg[k] = ((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7);
            reg[15] = ((reg[15] << 1) & 0xff) | (fb & 1);
            inp[bi] ^= (uint8_t)((msb & 0x80) >> bp);
        }
        memcpy(out + off, inp, 16);
    }
}

/* 한 후보: 1-bit CFB 로 len 바이트 복호화하되, 첫 블록 직후 deflate 헤더 필터로
 * 조기 종료한다. 통과하면 len 전체를 복호해 out 에 채우고 1, 아니면 0 을 반환.
 * CFB 는 블록이 연쇄(reg 가 이어짐)되므로 첫 블록은 항상 계산하고, 통과분만 나머지
 * 블록을 이어서 계산한다 → 탈락 후보(대다수)의 AES 연산을 1/8 로 줄인다. */
static int juno_cfb_screen(const uint8_t key[16], const uint8_t *ct, uint8_t *out, int len) {
    if (len < 16) return 0;
    __m128i rk[11];
    aes128_expand(key, rk);
    uint8_t reg[16];
    memset(reg, 0, 16);
    int off = 0;
    /* 첫 블록 — deflate 헤더가 확정되는 즉시 조기 판정.
       out[0] 은 i=7(AES 8회)에, LEN/NLEN(BTYPE=0)용 out[1..4]는 i=39 에 완성된다.
       탈락 후보 대다수는 8회만에 버려져 선별 비용이 128회 → 평균 수회로 줄어든다. */
    {
        uint8_t inp[16];
        memcpy(inp, ct, 16);
        int btype = -1;   /* -1: 미결정, 0/1/2: 통과 후보, -2: 통과확정 */
        for (int i = 0; i < 128; i++) {
            __m128i o = aes128_enc(_mm_loadu_si128((const __m128i *)reg), rk);
            uint8_t msb = (uint8_t)_mm_cvtsi128_si32(o);
            int bi = i >> 3, bp = i & 7;
            int fb = (inp[bi] >> (7 - bp)) & 1;
            for (int k = 0; k < 15; k++)
                reg[k] = ((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7);
            reg[15] = ((reg[15] << 1) & 0xff) | (fb & 1);
            inp[bi] ^= (uint8_t)((msb & 0x80) >> bp);
            if (i == 7) {                       /* out[0] 확정 */
                uint8_t b0 = inp[0];
                btype = (b0 >> 1) & 3;
                int hlit = (b0 >> 3) & 0x1f;
                if (btype == 1 || (btype == 2 && hlit <= 29)) { /* 통과: 전체 복호 진행 */ }
                else if (btype == 0 && (b0 >> 3) == 0) { /* LEN/NLEN 확인 위해 i=39 까지 */ }
                else return 0;                  /* 탈락 (AES 8회) */
            } else if (i == 15 && btype == 2) { /* 동적 허프만 HDIST(5비트) 유효성 */
                if ((inp[1] & 0x1f) > 29) return 0;
            } else if (i == 39 && btype == 0) { /* stored LEN == ~NLEN */
                if (!(((inp[1] ^ inp[3]) & 0xff) == 0xff && ((inp[2] ^ inp[4]) & 0xff) == 0xff))
                    return 0;
            }
        }
        memcpy(out, inp, 16);
    }
    /* 통과: 나머지 블록을 이어서 복호화 (reg 상태 유지) */
    for (off = 16; off < len; off += 16) {
        uint8_t inp[16];
        memcpy(inp, ct + off, 16);
        for (int i = 0; i < 128; i++) {
            __m128i o = aes128_enc(_mm_loadu_si128((const __m128i *)reg), rk);
            uint8_t msb = (uint8_t)_mm_cvtsi128_si32(o);
            int bi = i >> 3, bp = i & 7;
            int fb = (inp[bi] >> (7 - bp)) & 1;
            for (int k = 0; k < 15; k++)
                reg[k] = ((reg[k] << 1) & 0xff) | (reg[k + 1] >> 7);
            reg[15] = ((reg[15] << 1) & 0xff) | (fb & 1);
            inp[bi] ^= (uint8_t)((msb & 0x80) >> bp);
        }
        memcpy(out + off, inp, 16);
    }
    return 1;
}

/* 대량 스캔.
 * keys: n*16, ct: ct_len(16배수, 보통 128), dec_out: n*ct_len (호출자 할당).
 * 각 후보를 조기종료 CFB 로 걸러, 통과분만 전체 복호화해 dec_out 에 채운다.
 * flags[i]=1 이면 통과(파이썬이 inflate 로 최종 확인). 반환: 통과 개수.
 */
int juno_scan(const uint8_t *keys, int n, const uint8_t *ct, int ct_len,
              uint8_t *dec_out, uint8_t *flags) {
    int pass = 0;
    for (int i = 0; i < n; i++) {
        uint8_t *d = dec_out + (size_t)i * ct_len;
        int ok = juno_cfb_screen(keys + (size_t)i * 16, ct, d, ct_len);
        flags[i] = (uint8_t)ok;
        pass += ok;
    }
    return pass;
}

/* ---------------- SHA1 + junorouse KDF (키유도까지 C 에서 수행) ----------------
 * 기존 juno_scan 은 파이썬이 후보마다 SHA1 키유도(160바이트 버퍼 구성·필터·SHA1)를
 * 직렬로 해야 해서, C 엔진(AES-NI) 용량의 대부분이 거기서 낭비됐다(실측: C경로 벽시계의 85%).
 * juno_scan_pw 는 비밀번호 바이트를 받아 KDF 까지 C 에서(스레드별 GIL 해제) 처리한다.
 * SHA1/KDF 는 web/wasm/juno_wasm.c 와 동일 구현이며 파이썬 _hwp_derive_key 와 바이트 일치. */
static unsigned int rol32(unsigned int v, int n) { return (v << n) | (v >> (32 - n)); }

static void sha1_digest(const uint8_t *msg, int len, uint8_t out[20]) {
    unsigned int h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    uint8_t buf[256];                 /* KDF 입력은 최대 160바이트 → 고정 버퍼로 충분 */
    int n = len;
    for (int i = 0; i < n; i++) buf[i] = msg[i];
    buf[n++] = 0x80;
    while (n % 64 != 56) buf[n++] = 0;
    unsigned long long bits = (unsigned long long)len * 8;
    for (int i = 0; i < 8; i++) buf[n++] = (uint8_t)(bits >> (56 - 8 * i));
    for (int off = 0; off < n; off += 64) {
        unsigned int w[80];
        for (int i = 0; i < 16; i++)
            w[i] = (buf[off + 4 * i] << 24) | (buf[off + 4 * i + 1] << 16) | (buf[off + 4 * i + 2] << 8) | buf[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        unsigned int a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            unsigned int f, k;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            unsigned int t = rol32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol32(b, 30); b = a; a = t;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    unsigned int hh[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; i++) { out[4*i]=(uint8_t)(hh[i]>>24); out[4*i+1]=(uint8_t)(hh[i]>>16); out[4*i+2]=(uint8_t)(hh[i]>>8); out[4*i+3]=(uint8_t)hh[i]; }
}

static void derive_key(const uint8_t *pw, int pwlen, uint8_t key[16]) {
    uint8_t buf[160];
    memset(buf, 0, 160);
    for (int i = 0; i < pwlen; i++) {
        if (i * 2 + 1 >= 160) break;
        uint8_t prev = i ? pw[i - 1] : 0xEC;
        buf[i * 2] = (uint8_t)(((2 * prev) | (prev >> 7)) & 0xff);
        buf[i * 2 + 1] = pw[i];
    }
    uint8_t filt[160]; int fn = 0;
    for (int i = 0; i < 160; i++) if (buf[i] != 0) filt[fn++] = buf[i];
    uint8_t dig[20];
    sha1_digest(filt, fn, dig);
    for (int i = 0; i < 16; i++) key[i] = dig[i];
}

/* 비밀번호 기반 대량 스캔(KDF 포함).
 * pw: 후보 바이트 연결, off[n+1]: 각 후보 시작 오프셋(절대), ct: ct_len(16배수),
 * dec_out: n*ct_len, flags: n. 반환: 통과 개수. off 는 [0..n] 를 읽으므로 호출자는 n+1 개를 줘야 한다. */
int juno_scan_pw(const uint8_t *pw, const int *off, int n, const uint8_t *ct, int ct_len,
                 uint8_t *dec_out, uint8_t *flags) {
    int pass = 0;
    for (int i = 0; i < n; i++) {
        uint8_t key[16];
        derive_key(pw + off[i], off[i + 1] - off[i], key);
        int ok = juno_cfb_screen(key, ct, dec_out + (size_t)i * ct_len, ct_len);
        flags[i] = (uint8_t)ok;
        pass += ok;
    }
    return pass;
}
