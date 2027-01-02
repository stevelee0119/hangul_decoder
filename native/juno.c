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
