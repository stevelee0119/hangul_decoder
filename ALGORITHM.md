# HWP / HWPX 열기암호 알고리즘 명세

본 문서는 한글(HWP)·한글 OWPML(HWPX) 문서의 **열기암호(open password)** 복구를
위해 각 형식의 암호화 방식을 정리한 것이다. 특히 **모바일 한컴오피스(한컴독스)로
생성한 .hwp** 의 방식은 공개 문헌이 없어, 앱 네이티브 라이브러리
(`libhnccommon.so`)를 역설계해 확정했다.

> 본인 권한이 있는(본인이 만들었거나 열람 권한을 가진) 문서의 비밀번호 복구를
> 전제로 한다.

---

## 0. 대상 형식과 판별

| 형식 | 컨테이너 | 암호 | KDF | 판별 |
|---|---|---|---|---|
| HWPX | ZIP(OWPML/ODF) | AES-256-CBC | PBKDF2-HMAC-SHA1 | `mimetype`/`manifest.xml` |
| PC .hwp | OLE/CFB | AES-128 1비트 CFB (junorouse) | SHA-1(인터리브) | FileHeader `EncryptVersion == 4` |
| 모바일 .hwp | OLE/CFB | **DES-ECB** | **커스텀(압축+비트스프레드)** | FileHeader `EncryptVersion == 0` + 암호플래그 |

- OLE(.hwp) 는 시그니처 `D0 CF 11 E0 A1 B1 1A E1`.
  PC 한글은 **섹터 4096바이트(OLE v4)**, 모바일은 **512바이트(v3)** 를 쓴다.
- FileHeader 스트림 레이아웃: offset 32 버전, offset 36 속성 플래그
  (bit0 압축, bit1 열기암호, bit2 배포용), **offset 44 EncryptVersion**.
- 암호화된 각 스트림 끝에는 16바이트 트레일러가 붙으며, 그 안
  **offset −8..−4 위치에 상수 `38 A4 CE 59`** 가 고정으로 존재한다
  (EncryptVersion 4 계열 포맷 지문). payload 는 offset 0 에서 시작한다.

---

## 1. HWPX (ODF 표준 암호화)

ODF 패키지 암호화를 따른다.

```
key   = PBKDF2(HMAC-SHA1, password_key, salt, iterations, keySize)
          · password_key = SHA-256(UTF-8(password))
          · salt/iterations/keySize/iv 는 manifest.xml 의 encryption-data 에 기록
plain = AES-256-CBC-decrypt(key, iv, ciphertext)        # NoPadding
data  = raw-inflate(plain)
```

검증(중요): 체크섬은 **압축 해제된(inflate 후) 데이터** 앞 1024바이트의
SHA-256 이다. 표준 ODF(압축 데이터 기준)와 달라, hashcat 모드 18400 과
호환되지 않는다.

---

## 2. PC .hwp — EncryptVersion 4 (junorouse)

한글 7.0+ PC 버전의 열기암호. 커스텀 1비트 CFB.

### 2.1 키 유도

```
pw = password(latin-1 바이트)                 # 코드포인트>255 는 UTF-8 폴백
buf[160] 을 0 으로 초기화
for i in range(len(pw)):
    prev        = pw[i-1] if i>0 else 0xEC
    buf[2*i]    = ((2*prev) | (prev>>7)) & 0xFF
    buf[2*i+1]  = pw[i]
key = SHA-1( buf 에서 0 이 아닌 바이트만 모은 것 )[:16]     # AES-128 키
```

### 2.2 복호화 (1비트 CFB, IV=0)

16바이트 블록마다 128회 반복:

```
reg = 0 (16바이트)
블록마다:
  for i in 0..127:
    o   = AES-128-ECB-encrypt(key, reg)
    msb = o[0]
    bi, bp = i>>3, i&7
    fb  = (cipher_bit i)                     # 입력(암호문) 비트
    reg = (reg << 1) | fb                    # 128비트 좌시프트, LSB=fb
    plain_bit ^= (msb & 0x80) >> bp
data = raw-inflate(복호화 결과)
```

고속화: 내부 루프(블록당 AES 1024회)를 C + AES-NI 로 구현(`native/juno.c`).

---

## 3. 모바일 .hwp — DES-ECB + 커스텀 KDF (역설계 결과)

한컴독스(`com.hancom.docs.suite`) 안드로이드 앱이 만든 .hwp 의 열기암호.
표준 AES/SEED/PBKDF2 어떤 조합과도 맞지 않아, 네이티브 엔진
`libhnccommon.so` 를 디스어셈블해 확정했다.

### 3.1 역설계 근거 (libhnccommon.so, 심볼 보존 상태)

- 진입점 `HEN_Create(password, mode)` — mode 1/2 가 열기암호 경로.
- 키 유도는 아래 3.2 의 두 단계(압축 + 비트 순열).
- `setkey` 루틴이 **표준 DES 키 스케줄**(PC-1 치환 테이블, 16라운드,
  48비트 서브키 16개)을 수행 — 추출한 PC-1 테이블과 S-box(S1)가
  **표준 DES 와 완전히 일치**함을 확인.
- 블록 암호는 **DES(8바이트 블록) ECB**.

### 3.2 키 유도 (비밀번호 → 8바이트 DES 키)

```
# 1단계: 압축 — UTF-16LE 바이트를 7바이트 버퍼로 접어 넣는다
pw   = password 의 UTF-16LE 바이트열
buf  = [0]*8
for i, b in enumerate(pw):
    v        = buf[i % 7] ^ b
    buf[i%7] = ((v << 1) | (v >> 7)) & 0xFF       # 8비트 좌회전(rol8)

# 2단계: 비트 스프레드 — 56비트를 8바이트에 분배(바이트당 상위 7비트,
#         매 8번째 비트=parity 위치는 건너뜀). 이후 표준 DES 키 스케줄 입력.
key  = [0]*8
w11  = 0
for w8 in range(56):
    bit = (buf[w8>>3] >> (7 - (w8&7))) & 1
    if (w11 & 7) == 7: w11 += 1
    if bit: key[w11>>3] |= (0x80 >> (w11 & 7))
    w11 += 1
# key(8바이트)를 표준 DES 키로 사용 (parity 비트는 DES 가 무시)
```

### 3.3 스트림 복호화

```
payload = stream[: len-16]                  # 뒤 16바이트 트레일러 제거
payload = payload[: len//8*8]               # 8의 배수로 정렬
plain   = DES-ECB-decrypt(key, payload)     # NoPadding
data    = raw-inflate(plain)
```

검증 예: 비번 `89612!` → DES 키 `E0 32 38 88 2C C0 00 C4`. 평문/암호 쌍
(동일 문서의 무암호본/암호본)에서 BodyText·BinData(PNG)·Scripts 가 모두
바이트 단위로 일치함을 확인.

### 3.4 주의

- PC(junorouse)와 달리 **공개 KDF 가 아니므로**, 평문 쌍만으로는 역산이
  불가능하다(키스트림만 얻을 뿐 DES 키는 AES/DES 역산 불가). 반드시 앱
  바이너리의 KDF 를 확보해야 한다. 본 명세는 그 KDF 를 확정한 결과물이다.

---

## 4. 열기암호 검증 오라클 (크래킹용)

후보 비밀번호가 맞는지 빠르게 판정:

```
DocInfo payload 의 앞부분(정렬된 128~256바이트)을 해당 방식으로 복호화
→ raw-inflate (부분 복원 허용)
→ 첫 레코드 헤더(32비트 LE)에서 tag=헤더&0x3FF, level=(헤더>>10)&0x3FF
→ tag==0x10(HWPTAG_DOCUMENT_PROPERTIES) & level==0  이면 정답
  (BodyText 로 검증 시 유효 레코드 범위로 판정)
```

주의: 브라우저의 pako 는 잘린 deflate 스트림에 예외를 던지므로
`Z_SYNC_FLUSH` 로 부분 출력을 받아야 한다(파이썬 zlib 과 차이).

### 4.1 2단계 조기종료 선별 (junorouse 성능 핵심)

후보당 비용의 대부분은 1비트 CFB(블록당 AES 128회)다. 필터는 복호화 **첫 바이트**만
쓰므로, 다음 2단계로 탈락 후보의 AES 연산을 1/8 로 줄인다(정확도 불변).

```
1) 선별(screen): 첫 16바이트 블록만 복호(AES 128회) → d[0]
     btype = (d[0]>>1)&3 ;  hlit5 = (d[0]>>3)&0x1f
     if not (btype==2 and hlit5<=29): 탈락   # deflate 동적허프만 헤더
2) 통과분만: 나머지 블록까지 복호(reg 상태 이어서) → 128바이트
3) 확정: raw-inflate(부분) → head_ok(tag==0x10 & level==0)
         → 전체 DocInfo 레코드 워크로 끝까지 깨끗이 소비(pos==len, cnt>=2)
```

- 1단계 통과율은 약 23%(btype 1/4 × hlit 30/32). 통과분은 2·3단계에서 inflate
  실패로 즉시 탈락하므로, 전체 처리량은 선별 속도에 지배된다.
- 레코드 헤더(32비트 LE): `tag=h&0x3FF, level=(h>>10)&0x3FF, size=(h>>20)&0xFFF`
  (size==0xFFF 면 다음 4바이트가 확장 크기).

### 4.2 거짓양성 방지 (과거 버그)

초기 구현은 관대한 분기(`0<tag<0x200 and level<4`)로 쓰레기 inflate(28바이트,
tag=0x15b)를 통과시켜 **오탐**을 냈다. 현재는 (a) 첫 레코드 tag==0x10/level==0
엄격 검사 + (b) 전체 레코드 워크 완결(pos==len) 2중 확정으로 제거했다.

---

## 5. 암호 제거 파일 생성

- HWPX: ZIP 재작성, manifest 의 encryption-data 제거, 스트림 복호화·재압축.
- .hwp: 각 암호화 스트림을 복호화·압축해제해 저장, FileHeader 의 압축(bit0)·
  열기암호(bit1) 플래그 해제, EncryptVersion=0 으로 변경 후 **OLE/CFB 재작성**
  (`ole_writer.py`, `web/hwp_ole.js`).

---

## 6. 후보 생성(탐색) 알고리즘

맞는 비밀번호를 찾기 위해 후보를 **적중률 높은 순서**로 생성해 4장의 오라클로 검증한다.

### 6.1 두벌식(2-set) 한글→영문 변환 규칙 (일반 규칙, 목록 아님)

한국 사용자는 한글 단어를 영문 모드로 입력한 ASCII 문자열을 비밀번호로 자주 쓴다
(예: `전발`→`wjsqkf`, `비밀번호`→`qlalfqjsgh`). 본 프로그램은 **임의의 한글**을
두벌식 자판 매핑으로 변환한다(하드코딩 목록 아님).

```
완성형 음절(U+AC00..U+D7A3): idx=code-0xAC00
  cho = idx//28//21 ; jung = (idx//28)%21 ; jong = idx%28
  변환 = KEY(cho) + KEY(jung) + KEY(jong)       # 겹받침·복합모음은 2키로
낱자모(U+3131..U+3163): 단일 매핑표
```

- 자모→키: ㄱ=r ㄴ=s ㄷ=e ㄹ=f … ㅏ=k ㅓ=j ㅗ=h … (쌍자음=Shift, 예 ㄲ=R).
- 복합: ㅘ=hk, ㅙ=ho, ㅚ=hl, ㅝ=nj, ㅞ=np, ㅟ=nl, ㅢ=ml;
  겹받침 ㄳ=rt, ㄺ=fr, ㄼ=fq, ㅄ=qt …
- **검증 기준**: 물리 자판 배열에서 독립 산출한 기대값과 전체 11,172 음절 + 51 낱자모
  = 11,223개를 대조해 불일치 0. (Python 엔진과 JS 엔진 상호 일치도 확인)

### 6.2 자동 모드 순서 (힌트 없음, 싼 것·적중률 높은 것 우선)

| 순 | 단계 | 내용(예) |
|---|---|---|
| 1 | 고확률 | 상위 유출 암호 + 키보드워크(`1q2w3e4r`,`qazwsxedc`) + 반복/연속(`1111111`,`87654321`) |
| 2 | 한글 상용어(엄선 44) | 두벌식 변환 + 경량 접미/특수 |
| 3 | 한글 사전(≈18,000, 빈도순, 군사용어 우선) | 두벌식 변환 + 경량 접미(`"",1,12,…,!,1!,2023..2026`) |
| 4 | 날짜·생년월일 | YYYYMMDD / YYMMDD / MMDD |
| 5 | 숫자 1~6자리 | 무차별 |
| 6 | 숫자+특수문자 | `89610!`, `1234!@`, `!1234` |
| 7 | 영문/영문+숫자/전체문자 | 길이 한계 내 무차별 |

### 6.3 힌트/단어목록 경로 (`gen_words`)

입력 단어(한글→두벌식 변환 + 대소문자/leet 변형)에 다음 패턴을 **먼저** 적용:

- 단어+접미, 단어+특수(1~2)
- **한글+숫자(1~4)+특수(1~2) 자리 3종**(우선순위): ①한글·숫자·특수 `wjsqkf12!`
  ②특수·한글·숫자 `!wjsqkf12` ③숫자·한글·특수 `12wjsqkf!`
- 단어+연도(1970~2026)(+특수), 단어+월일, 단어+4자리, 숫자/연도+단어,
  두 단어 조합, 단어+생년월일(YYMMDD/YYYYMMDD), 단어+6자리

---

## 7. 가속 (성능)

| 환경 | 방식 | 처리량(측정, 2코어 기준) |
|---|---|---|
| PC/CLI | C + AES-NI(`native/juno.c`), 2단계 선별, 멀티스레드(GIL 해제) | 약 72,000/s |
| 웹(브라우저) | WebAssembly(소프트웨어 AES-128+SHA1, `web/wasm/juno_wasm.c`→`juno.wasm`, base64 내장) | 약 12,000/s (순수 JS ≈1,200/s 대비 ~10×) |
| 웹 폴백 | aes-js(WASM 미지원 시) | 느림 |

- WASM/C 모두 **첫 블록 선별 → 통과분만 전체 복호** 구조. 통과분(소수)만 JS/파이썬이
  inflate+레코드워크로 확정. **WASM 출력은 파이썬과 바이트 동일**함을 검증.
- 모바일 DES 경로는 가속 대상 아님(가벼움). HWPX 는 WebCrypto(비동기) 사용.

---

## 8. 근거(국내 사용자 비밀번호 연구)

- 연세대(정보보호학회논문지 26(4), 2016): 유출 비밀번호 **약 78%가 6~10자**,
  구조는 문자(69~75%)·숫자(23~43%)·특수(0.4~1.9%), 평균 1.6~2.2청크 →
  "문자+숫자","문자+숫자+특수"가 지배적.
- 고려대(ICT Express 2026): 한국 도메인 388.7만 건 중 **16.78%가 두벌식 한글 단어**
  포함. 한글 사전 추가 시 추측률 **40.5→49.4%**. 빈도 **상위 ~18.5k로 79.8% 유지**.
  한글 단어 명사 중 **인명 41.69%**(단, 인명 목록 추가의 기여는 미미 → 특정 대상은
  힌트가 결정적). → 본 프로그램의 두벌식 변환·사전 크기·구조 우선순위를 이 결과에 맞춤.

## 9. 적중 범위와 한계 (검증 시 참고)

- **잘 찾음**: 흔한 유출 암호·키보드워크·반복/연속 숫자, 두벌식 한글 상용어(±숫자/특수),
  단어+숫자(+특수), 날짜·생년월일, 숫자+특수, 짧은 무차별.
- **못 찾음(원리적)**: 길고 불규칙한 무작위(영대소+숫자+특수 9자+), 사전/힌트 밖의
  임의 한글 3글자+ 조합(전수 5.1×10^18로 불가), 사전 밖 긴 영문. → 힌트/단어목록 필요.

---

## 10. 참고

- 한글 문서 파일 형식 5.0 (한컴 공개 규격) — 레코드 구조.
- pyhwp `hwp5/distdoc.py` — 배포용 문서(별개 방식) 참고.
- "보안수준 보통으로 암호화된 한글 문서 파일 구조 5.0 … 복호화 방안 연구",
  디지털포렌식연구 18(5):67–78 (2024) — 관련 연구(유료, 본 모바일 방식과 별개).
- 모바일 KDF/DES 는 본 저장소가 `libhnccommon.so` 역설계로 독자 확정.

---

## 11. 외부 감사 대응 수정 (2026-12, 타 에이전트 검증 반영)

실제 재현으로 확인된 결함을 수정하고 회귀 검증했다.

1. **[정확도] BTYPE 필터 거짓 음성**: 2단계 선별이 `BTYPE==2`(동적 허프만)만 허용해
   zlib 이 소형 스트림에 쓰는 `BTYPE==1`(고정 허프만) 정답을 탈락시키던 문제.
   → `BTYPE==1 || (BTYPE==2 && HLIT<=29)` 로 수정(C/WASM/JS). btype=1 소형 DocInfo를
   C·WASM·JS·Python 모두 정답으로 통과함을 재현 검증.
2. **[정확도] BodyText 폴백 C 경로 실패**: `DocInfo<128B` 로 `BodyText`(첫 태그 0x42,
   `is_doc=False`) 로 폴백한 문서를 C 고속경로가 `_head_ok`(tag 0x10) 무조건 검사로
   100% 탈락시키던 문제. → `is_doc` 분기 추가(0x10 게이트는 DocInfo 에만). 재현 검증.
3. **[출력 손상] 복호화 16B 절삭 데이터 유실**: junorouse(1비트 CFB)인데 payload를
   16배수로 잘라 비정렬 파일(예: plan2 payload 1064B)에서 최대 15B 유실. → junorouse는
   0패딩 후 전체 복호→원길이 복원(DES만 8정렬 유지). plan2 산출 DocInfo 5,421B 완전
   일치 검증(Python·웹 동일).
4. **[효율] 탐색 순서 P/C 역전**: 힌트 경로에서 `gen_ko_mix`(단어당 7.3M)가 값싼
   `단어+연도`(513)·`단어+월일`·`단어+4자리`보다 먼저 돌던 문제. → ko_mix를 그 뒤로
   이동(`단어+2024`=36번째, ko_mix=170,220번째로 역전 해소).
5. **[호환] macOS NFD 한글 미처리**: 변환 전 `NFC` 정규화 추가(Python·웹). NFD('전발')→wjsqkf.
6. **[일관성] Python `capitalize()` vs 웹 불일치**: 쌍자음 대문자(ㄲ=R 등)를 소문자로
   바꾸던 `capitalize()` 대신 첫 글자만 대문자화(`w[:1].upper()+w[1:]`)로 웹과 일치.
7. **[규격] OLE 미사용 디렉터리 슬롯**: `0x00000000` → NOSTREAM(`0xFFFFFFFF`), objectType=0
   (MS-CFB §2.6.3). olefile 검증 통과.
8. **[안정성] 레거시 EncryptVersion(1/2/3) 오분류**: 모바일 DES로 잘못 분기하던 것을
   "구형 미지원" 명확 안내로 수정(Python·웹).
9. **[안정성] OLE DIFAD 미구현 대용량 가드**: 약 6.8MB(109 FAT 섹터) 초과 시 손상 파일
   대신 명확한 오류로 중단(Python·웹).

### 남은 알려진 한계(미수정, 영향 낮음)
- `count_words`/`count_ko_dict` 모수는 진행률(ETA) 표시용 근사이며 실제 탐색엔 영향 없음.
- 자동모드 후반 `gen_brute` 단계 간 일부 중복(ld 가 d·l 재검사). 대부분 그 전에 발견돼
  실질 영향은 작음.
- junorouse 비-ASCII 비밀번호는 UTF-8 로 처리(Windows 한컴은 UTF-16LE 가능성). 두벌식
  한영타(ASCII) 및 모바일(UTF-16LE 확정)에는 영향 없음.
- HWPX 매니페스트 URI(알고리즘/체크섬) 하드코딩 — 한컴 저장본 외 외부 ODF 호환 저장본은
  미대응 가능.

---

## 12. 2차 외부 감사 대응 수정 (2026-12, 반례 재현 기반)

1차 수정(11장)에서 놓친 경로와 확장 반례를 실측 재현 후 수정·검증했다(Python·C·JS·WASM 4경로).

- **[치명] 비정렬(non-16B) deflate verify 실패**: 1차 수정이 `decrypt_to`에만 적용되고
  `verify_params`/`buildVerify`의 `ctfull`은 여전히 16배수 절삭 → `records_ok(pos==n)`가
  끝 1~15바이트 누락으로 실패(정답 탈락). → `ctfull`은 전체 보존, 고속 선별용 `ct`만 블록
  경계로 절삭. 패딩 없는 386B(deflate%16=2) 파일에서 C·WASM·JS·Python 모두 정답 통과 재검증.
- **[정확도] BTYPE=0(stored) 거짓 음성**: 저중복 소형 스트림을 zlib 이 무압축 저장(BTYPE=0)
  하면 선별 탈락. → `BTYPE==0 && (b0>>3)==0 && LEN==~NLEN` 검증 추가(오탐 1/8.4M). RFC1951
  유효 블록 3종(0/1/2) 전수 커버. stored 파일 정답 통과 재검증.
- **[정확도] 웹 BodyText 폴백 누락**: `buildVerify`에 `DocInfo<128B` 시 `BodyText/Section0`
  폴백 및 `is_doc` 분기가 없어 웹에서 100% 실패. → 폴백·`is_doc`(첫 태그 제약 해제) 반영.
  웹 JS·WASM 모두 BodyText 정답 통과 재검증.
- **[일관성] `_ko_mix_bases` 쌍자음 대문자 손실**: `capitalize()` 잔존(`토끼`→`xhRl`의 R이
  소문자화)으로 웹과 후보 불일치. → 첫 글자만 대문자화로 수정(`['xhRl','XhRl']`).
- **[안정성] 웹 `readOle` 0바이트 스트림 크래시**: 크기 0 스트림에서 `RangeError`. → 가드 추가.
- **[안정성] EncryptVersion 방어 강화**: `1/2/3`만 거부하던 것을 `0,4` 외 전부 거부로(미래/구형
  오분류 방지, Python·웹).

### 추가 커버리지 향상(근거: 2차 감사 제안)
- **한글 사전 대소문자/Shift-생략 변형**: 사전 단어에 원형 + (쌍자음 포함 시) Shift 미입력
  소문자형(`빨강`→`Qkfrkd`/`qkfrkd`) + 첫글자 대문자형(정책 대응)을 함께 생성.
- **날짜+특수문자**: `gen_dates`가 `YYYYMMDD`/`YYMMDD`/`MMDD`에 특수문자 1개를 덧붙임
  (`850821!`, `20241220!` 등 국내 문서 빈출).

### 아직 반영하지 않은 개선 제안(규모 큼 — 사용자 우선순위 대기)
- 속도: 선별 조기종료(out[0]는 AES 8회면 확정 → 탈락 후보 128→8회), CFB `reg` 키무관 사전계산,
  웹 Web Worker 멀티코어, WASM T-table/SIMD AES.
- 커버리지: 문서 파일명·`\x05HwpSummaryInformation`(작성자·연도)에서 자동 힌트 추출,
  junorouse 비-ASCII UTF-16LE/CP949 듀얼 KDF, OLE DIFAT(>6.8MB), HWPX 외부 ODF 매니페스트 동적 파싱.

---

## 13. 속도·커버리지 개선 (2026-12, 제안 ①② 반영)

**① 선별 조기종료 (native 큰 폭, 웹 소폭)**: 1-bit CFB 선별에서 `out[0]`은 AES 8회(i=7),
BTYPE=0 LEN/NLEN은 40회(i=39)에 확정된다. 이를 이용해 탈락 후보를 128회 전부 돌리지 않고
8회(또는 40회)에서 조기 종료하도록 수정(C/WASM). 추가로 BTYPE=2 생존자는 HDIST<=29 로 한 번
더 거른다. 또 junorouse 고속 ct 를 256B→128B(8블록, head_ok 충분)로 축소해 생존자 복호 비용을
절반으로 낮췄다.
- 측정: C(AES-NI, 2코어) 약 56k→**87k/s**(BTYPE 0/1/2 교정 후에도 기존 72k 상회).
  웹 WASM 약 7.8k→**8.9k/s**(생존자 소프트웨어 AES가 지배적이라 상승폭 작음 — 웹 추가 가속은
  Web Worker/T-table 필요).

**② 파일명·메타데이터 자동 힌트**: 암호화되지 않은 파일명과 OLE `\x05HwpSummaryInformation`
(제목·작성자·연도)에서 토큰(한글 단어·인명·부서명·6/8자리 날짜·연도)을 자동 추출해 0순위 힌트로
투입한다. 웹은 힌트칸이 비어 있으면 자동 채워 사용자가 확인·수정 가능. CLI 는 `--auto` 시 자동,
`--no-auto-hint` 로 끌 수 있다. 실측: '전발.hwp'(암호 wjsqkf12!)를 파일명 힌트만으로 자동 크랙,
SummaryInformation 에서 제목/작성자/연도까지 추가 추출 확인(고려대 연구의 "특정 대상은 문서별
힌트가 결정적" 결론과 부합).

## 14. 웹 멀티코어 병렬화 (Web Worker 풀)

브라우저 WASM 단일스레드는 생존자 소프트웨어 AES가 지배해 ~8.9k/초에 그친다.
이를 코어 수에 비례해 끌어올리기 위해 Web Worker 풀을 붙였다.

구조
- 메인 스레드가 `min(navigator.hardwareConcurrency, 8)` 개 워커를 Blob 으로 생성.
- 초기화: 각 워커에 `WebAssembly.Module`(구조화 복제) + 해당 파일의 `ct·ctfull·isDoc` 를 1회 전송.
- 워커 본체는 **자립 확정**한다: 받은 모듈로 WASM 인스턴스 생성 → `scan`(블록0 선별)
  → 생존자만 pako 로 inflate→headOk → `decrypt1`(ctfull 전체 복호)→inflate→recordsOk.
  즉 생존자(약 47%)를 메인으로 되돌리지 않고 워커 내부에서 끝까지 판정하여,
  메인-워커 간 전송은 **정답 1건 + 처리 개수**로 최소화한다.
- 후보 생성은 메인 스레드 제너레이터가 담당하고, 유휴 워커에 배치(3,000개)를 라운드로빈 공급.
- `decrypt1`(WASM, 무조건 전체 CFB 복호 export)은 Python `_hwp_cfb_decrypt` 와 바이트 동일 검증.

폴백
- `Worker` 미지원·Blob 워커 실패·초기화 오류 시 `WasmPool.ensure` 가 false → 기존
  단일스레드 WASM 경로로 자동 전환(기능 손실 없음).

검증 범위(본 환경 한계)
- 워커 **본체 로직**(선별+확정)은 격리 컨텍스트에서 모듈 주입 후 init→배치 실행으로
  btype2·비정렬·stored·BodyText 4종 모두 정답 반환 확인.
- 다만 **실제 다중 코어 병렬 가속**은 이 샌드박스에서 Worker 가 뜨지 않아 수치 측정 불가.
  실브라우저에서 코어 수에 비례한 처리량 상승이 기대되며, 안되면 단일스레드로 폴백된다.

### 남은 후보(웹 속도): WASM T-table/SIMD AES(생존자 확정 3~5×).
