# HWP / HWPX 열기암호 복구 도구

본인 권한이 있는 한글 문서(.hwp / .hwpx)의 **열기암호를 복구**하고, 선택적으로
**암호가 제거된 사본**을 생성한다. 네 가지 경우를 모두 지원한다.

| 대상 | 방식 | 상태 |
|---|---|---|
| HWPX (PC·모바일 공통) | ODF: PBKDF2-HMAC-SHA1 + AES-256-CBC | ✅ |
| PC .hwp | junorouse: SHA-1 KDF + AES-128 1비트 CFB | ✅ |
| 모바일 .hwp | DES-ECB + 커스텀 KDF (역설계) | ✅ |

알고리즘 상세는 [`ALGORITHM.md`](./ALGORITHM.md) 참조.

> ⚠️ **법적 고지 — 본인 권한 문서 전용.** 이 도구는 **사용자 본인이 소유하거나
> 복구 권한을 가진 문서의 분실 암호 복구**만을 목적으로 한다. 타인의 문서나
> 접근 권한이 없는 문서에 사용하는 것은 금지되며, 그로 인한 법적 책임은 전적으로
> 사용자에게 있다. 모든 처리는 로컬(사용자 기기)에서만 이뤄지며 파일·암호는
> 외부로 전송되지 않는다. 라이선스 및 면책은 [`LICENSE`](./LICENSE) 참조.

---

## 1. 데스크톱 앱 (설치형, 풀 성능 — 권장)

`hwp_recover_gui.py` — 표준 라이브러리(Tkinter) GUI. 브라우저 없이 네이티브
엔진으로 동작해 **최고 성능**(PC junorouse는 C+AES-NI, 그 외 멀티코어)을 냅니다.

```bash
python hwp_recover_gui.py          # Windows/macOS 공식 파이썬엔 Tkinter 포함
pip install cryptography olefile pycryptodome
cd native && gcc -O3 -march=native -maes -shared -fPIC -o libjuno.so juno.c  # 선택(가속)
```

기능: 파일 여러 개 선택 → 힌트(선택) 입력 → "암호 찾기 시작". 진행률·속도 표시,
중지, 찾은 암호 표시, 복호화 파일 저장. **힌트가 있으면 반영하고, 없어도 자동 동작**.

**단독 실행파일(설치 없이 배포)** — PyInstaller 로 .exe/.app 빌드:
```bash
pip install pyinstaller
pyinstaller --onefile --windowed --add-binary "native/libjuno.so:native" \
            --add-data "ole_writer.py:." hwp_recover_gui.py
# Windows: libjuno.dll 로 빌드(아래), 구분자 ';' 사용
```
(Linux/.so, Windows/.dll, macOS/.dylib — 각 OS에서 juno.c 를 그 OS용으로 컴파일)

성능 기준: PC junorouse 는 C 가속(SHA1 키유도까지 C, AES-NI)으로 순수 파이썬 대비 수십 배,
모바일 DES·HWPX PBKDF2 는 비용대로. 절대 처리량(/s)은 CPU·코어 수에 따라 다르며, 코어가
많을수록 빨라집니다. (세부 측정·근거는 ALGORITHM.md §7·§13·§17.)

## 2. 웹 도구 (설치 불필요, 로컬 전용)

`web/index.html` — 라이브러리 내장 단일 파일. 브라우저에서 열고 파일을
끌어다 놓으면 자동으로 암호를 탐색한다. 파일·암호는 기기 밖으로 나가지 않는다.

- .hwp / .hwpx 자동 판별, 찾은 암호 표시, 같은 암호로 다른 파일 일괄 해제.
- 후보 단어(이름·부서·사업명·날짜 등)를 넣으면 패턴을 붙여 집중 탐색.
- **메타데이터 자동 힌트**: 파일명과 OLE SummaryInformation(작성자·제목·연도)에서
  토큰을 자동 추출해 힌트칸에 병합한다(기존 입력 보존). 3음절 이름은 성 제외 이름
  (`홍길동`→`길동`), 부서·기관명은 2글자 약어(`기획재정부`→`기재`, `정보통신과`→`정통`)도
  함께 생성한다.
- **문서 정보 우선 후보**(웹·CLI `--auto`·데스크톱 공통, .hwp 전용): 암호 없이 읽히는
  `_LinkDoc` 의 윈도우 로그온명과 요약정보의 생성·수정일을 조합한 소량 후보를 가장 먼저 시도한다.
- **복호화 파일 다운로드**로 암호 제거 사본 저장.
- **타임라인**(.hwp 전용): 파일 목록의 `타임라인` 버튼으로 문서 안에 남은 시각을 표로 보고 CSV 로 저장한다.

## 3. CLI (`hwp_recover.py`)

```bash
# 아는/후보 암호로 바로 시도
python hwp_recover.py secret.hwp --try "test1234,hong0821"

# 후보 단어 패턴 탐색 (연도·생일·숫자·특수문자 자동 조합)
python hwp_recover.py secret.hwp --words "홍길동,hong,인사과,2024"

# 자동(사전·마스크·무차별 포함) + 복호화 사본 생성
python hwp_recover.py secret.hwp --auto --out recovered.hwp

# 타임라인 CSV (암호를 알면 --try 로 함께 지정해야 본문 항목까지 포함)
python hwp_recover.py secret.hwp --try "test1234" --timeline timeline.csv
```

주요 옵션: `--try`, `--words`/`--wordlist`, `--dict`, `--mask`, `--brute`
(`--charset/--min/--max`), `--auto`, `--out`, `--timeline`, `--workers`.

**타임라인(`--timeline`, 데스크톱 `타임라인 저장`, 웹 `타임라인`)**: 저장소·요약정보·미리보기 경로·미할당 영역의
시각은 암호 없이, 개체번호·메모·변경 추적은 암호를 푼 뒤에 나온다. 암호가 없는 .hwp 에도 쓸 수 있다.
각 항목은 `기록값`(파일에 시각으로 적힌 값)·`추정`(계산으로 풀어낸 값)·`고정값`(서식이 넣은 값)으로 구분한다.
**원본 파일에서 실행할 것** — 복호화 사본에는 미할당 영역이 남지 않는다. 한계는 ALGORITHM.md §16 참고.

**한글을 영문 모드로 친 암호(두벌식)**: 힌트나 단어목록에 한글 단어를 넣으면
**임의의 한글 단어**를 두벌식 영문 키스트로크로 변환해 함께 시도합니다(규칙 기반,
목록 무관). 완성형 음절 11,172자 + 낱자모(ㄱ=r, ㅏ=k, ㄳ=rt …)를 모두 변환하며,
독립 기준(두벌식 물리 자판)으로 전수 검증했습니다. 예: `전발→wjsqkf`,
`회의록→ghldmlfhr`, `닭→ekfr`, `값→rkqt`. 특수문자 1~2개 조합(`단어!`, `단어!@` 등)도
함께 생성합니다.

**한글 상용어 사전(기본 탑재)**: 순수 한글 2~4음절 상용어 약 18,000개(wordfreq 빈도 데이터)를
`ko_dict.txt`로 내장합니다. 힌트가 없어도 자동모드에서 이 사전을 두벌식 영문으로 변환해
경량 접미(숫자·특수)와 함께 시도하므로, 흔한 한글 암호를 현실적 시간에 커버합니다.
단, 1~3글자 한글 "전수조사"는 조합이 5.1×10^18로 물리적으로 불가능하며(어떤 속도로도 수십~수백만 년),
커버리지는 사전·힌트의 품질에 달려 있습니다.

**속도 가속**:
- 웹: junorouse를 **WebAssembly**(소프트웨어 AES-128+SHA1, `web/wasm/juno_wasm.c` → `juno.wasm`, base64 내장)로
  대량 선별하고 통과분만 JS로 확정 → 순수 JS(aes-js) 대비 약 10배. WASM 미지원 시 자동으로 JS 폴백.
- 웹 **멀티코어(Web Worker 풀)**: 코어 수(최대 8)만큼 워커가 WASM 선별+확정을 병렬 수행하고
  정답만 메인에 반환 → 코어 수에 거의 비례한 가속이 기대됩니다(아키텍처상 기대치이며, 개발
  샌드박스에서는 Worker 제약으로 처리량 수치는 측정하지 못하고 정확성만 검증 — ALGORITHM.md §14).
  Worker 미지원·실패 시 단일스레드 폴백.
- 공통 선별 최적화: 1-bit CFB 필터가 복호화 첫 바이트만 쓰므로, 첫 블록으로 대다수(약 47%가 통과)를
  조기 탈락시키고 통과분만 전체 복호. 절대 처리량은 CPU 의존(ALGORITHM.md §7·§13·§17).

**한글+숫자+특수 혼합(자리 순서 3종)**: 한글(≤3자 기준) + 숫자 1~4개 + 특수문자 1~2개를,
세 요소의 자리 순서 세 가지로 조합해 탐색합니다 — 우선순위대로
①한글·숫자·특수(`wjsqkf12!`) → ②특수·한글·숫자(`!wjsqkf12`) → ③숫자·한글·특수(`12wjsqkf!`).
힌트가 없으면 일반 영문 무차별 탐색이 이 영역을 포괄하며(느림),
한글 단어목록(--wordlist)을 주면 전부 변환합니다.

의존성:
```bash
pip install cryptography olefile pycryptodome   # pycryptodome 은 DES(모바일)용
```

### PC junorouse 속도 가속 (선택)

```bash
cd native && gcc -O3 -march=native -maes -shared -fPIC -o libjuno.so juno.c
```
`native/libjuno.so` 가 있으면 PC .hwp 탐색에 자동으로 C+AES-NI 경로를 쓴다
(순수 파이썬 대비 수십 배). 없으면 순수 파이썬으로 동작.

---

## 4. 구성

```
hwp_recover_gui.py 데스크톱 GUI 앱(설치형, 풀 성능)
hwp_recover.py     통합 크래커(HWPX/PC hwp/모바일 hwp) + 복호화 사본 생성
hwp_timeline.py    문서 내부 시각 타임라인(.hwp)
ole_writer.py      OLE2/CFB 작성기(.hwp 재작성용)
ko_dict.txt        한글 상용어 사전(빈도순 약 18,000, 군 용어 우선)
ko_mil.txt         군 용어 사전(계급·제대·병과 등)
native/juno.c      junorouse 1비트 CFB C+AES-NI 가속
web/index.html     브라우저 도구(빌드 결과, 모든 라이브러리·사전·WASM 내장)
web/template.html  index.html 빌드용 템플릿
web/hwp_ole.js     OLE2 읽기/쓰기(JS)
web/hwp_crypto.js  junorouse + 모바일 DES(JS)
web/hwp_timeline.js 타임라인(hwp_timeline.py 와 같은 규칙)
web/app.js         UI·탐색·힌트·워커풀 로직
web/ko_dict.js     한글 사전(JS 내장용)
web/juno_wasm.js   WASM 로더(모듈 캐시·스캐너)
web/worker_logic.js Web Worker 본체(선별+pako 확정)
web/worker_src.js  pako+워커본체 결합 소스(빌드 산출, index.html 내장)
web/node_worker.js Node worker_threads 벤치/검증용(브라우저와 동일 로직)
web/wasm/juno_wasm.c junorouse WASM 소스(AES-128+SHA1)
web/wasm/juno.wasm   빌드된 WASM, juno.wasm.b64 는 base64
scripts/mob_*.py   모바일 .hwp(DES) 역설계 분석 스크립트
ALGORITHM.md       암호화 방식 명세(역설계 결과 포함)
tests/             자동 테스트(합성 문서 사용): python -m unittest discover -s tests
                   · node --test tests/test_ole.js
```

---

## 5. 한계와 유의

- 자동 탐색은 **후보/패턴이 있을 때** 실용적이다. 단서 없는 길고 복잡한
  암호의 무차별 탐색은 비현실적이며, 특히 PC junorouse 는 느리다.
- 모바일 .hwp 는 DES 라 매우 빠르다.
- 암호 제거 .hwp 사본은 구조·내용 검증을 마쳤으나, 한컴오피스에서의 실제
  열림 여부는 환경에 따라 확인이 필요하다(비번으로 바로 여는 경로는 항상 유효).
- 복호화 사본은 내부 저장소의 생성·수정 시각을 원본대로 유지하지만 **증거 원본을 대신하지 못한다**.
  FileHeader 가 바뀌고 미할당·슬랙 영역이 사라지므로, 감정·분석에는 원본과 해시값을 보존할 것.
- 본인 권한 문서에만 사용할 것.

## 6. 근거 기반 패턴 우선순위 (국내 사용자 연구 반영)

국내·해외 유출 데이터 및 연구를 바탕으로 자동 탐색 순서를 적중률 높은 순으로 구성했다.

핵심 근거:
- 국내 유출 비밀번호의 약 78%가 길이 6~10자에 집중되고, 구조는 "문자-숫자-특수"
  청크(평균 약 1.75청크)에 집중됨 — 국내 웹사이트 패스워드 미터 분석(정보보호학회논문지, 2016).
- 한국 도메인 3,900만여 건 유출 분석에서 언어(한글 자판) 의존적 패턴이 뚜렷함 —
  Korea Univ., "The Threat of Password Guessing Attacks Exploiting Linguistic Characteristics"(IEEE, 2023).
- ASCII 비밀번호를 두벌식(QWERTY) 역변환하면 유효한 한글 단어가 복원되어 추측률이
  상승함 — "A framework for language-aware password security ... Korean passwords"(2025).
- 2025년 한국 상위 비밀번호: 1111111, admin, 123456, 111111, 1q2w3e4r, 1q2w3e4r5t,
  a123456789 등 — 숫자열·키보드 배열이 다수(NordPass 2025, 세계일보 보도 2025-11).

적용(자동모드 순서):
1) 고확률: 상위 유출 암호 + 키보드 워크(1q2w3e4r 등) + 반복/연속 숫자(1111111 등)
2) 한글 상용어(엄선) → 한글 상용어 사전(약 18,000, 군사 용어 우선) 두벌식 변환 + 경량 접미
3) 날짜·생년월일 → 숫자 1~6자리 → 숫자+특수문자 → 영문/영문+숫자 무차별
구조적으로 "단어+숫자", "단어+숫자+특수"(문자-숫자-특수 청크)를 우선 생성한다.

출처:
- 국내 웹사이트 패스워드 미터 분석: https://www.koreascience.kr/article/JAKO201621650895711.view
- Korea Univ. 한국 도메인 패스워드 추측 연구: https://ieeexplore.ieee.org/document/10637306/
- 한국어 기반 패스워드 프레임워크(2025): https://www.sciencedirect.com/science/article/pii/S2405959526001724
- NordPass 2025 한국 순위 보도: https://www.segye.com/newsView/20251121505053

### 6.1 업로드 논문 2건 정밀 분석 반영 (2026-12)

**국내 웹사이트 패스워드 미터 분석(김경훈·권태경, 정보보호학회논문지 26(4), 2016):**
- 유출 비밀번호의 약 78%가 길이 6~10자(Fig.1a).
- 청크 구조: 문자 69.4~74.9%, 숫자 23.2~42.7%, 특수문자 0.4~1.9%(Table1).
  평균 1.6~2.2청크 → "문자+숫자", "문자+숫자+특수"가 지배적(Password1234! = 문자/숫자/특수).
  → 본 프로그램은 단어+숫자, 단어+숫자+특수를 우선 생성하도록 구성됨.

**A framework for language-aware password security: Korean(Chae 외, 고려대, ICT Express 2026):**
- 한국 도메인 388.7만 건 중 65.2만(16.78%)이 두벌식 한글 단어 포함(Table3) — ASCII를
  QWERTY 역변환해 한글 복원(본 프로그램의 두벌식 변환과 동일 원리).
- 한글 사전 추가 시 JtR 추측률 40.5%→49.4%(+8.9%p, Table4).
- 빈도 Freq>3로 약 18,547개로 줄여도 개선분 79.8% 유지(최적 크기, Table2/4.4절).
  → 본 프로그램 한글 사전을 빈도순 약 18,000개로 맞춤.
- 한글 단어 명사 분류: 인명 41.69%(최다), 수량 20.55%, 애매 31.57%(Table5).
  단, 인명 목록 추가의 추측률 기여는 미미(47.6→47.9%, Table6) — 특정 대상의 인명은
  사전 일괄보다 "힌트/단어목록"이 결정적.
- "비밀번호1!"→"qlalfqjsgh1!" 예시로 본 구조의 예측 가능성 확인.

**실무 결론(근거 기반):** ① 상위 유출·키보드워크·반복숫자 → ② 두벌식 한글 사전(18k,
빈도순, 군사 용어 우선) → ③ 단어+숫자(+특수) 구조 → ④ 날짜·숫자·숫자+특수·무차별 순.
특정 대상(이름·부대·사업명)은 힌트 입력이 가장 강력하다.

---

## 7. 라이선스

MIT License — 자세한 조건과 면책은 [`LICENSE`](./LICENSE) 참조.

**사용 범위 제한:** 본 소프트웨어는 사용자 본인이 소유하거나 복구 권한을 가진
문서의 분실 암호 복구에만 사용해야 한다. 권한 없는 문서에 대한 사용은 금지되며,
그에 따른 모든 법적 책임은 사용자에게 있다(§법적 고지 참조).
