# 공급망 점검 — 서버 (단계 8의 서버 부분)

`bash supply-chain/run.sh rtu-server:locked` (이미지는 `docker build -t rtu-server:locked server/`).
[airgap-rag-lab](https://github.com/zeldaim/airgap-rag-lab)과 **같은 스크립트**를 쓴다. 방법·한계·서명 키 취급은 그쪽 [`supply-chain/README.md`](https://github.com/zeldaim/airgap-rag-lab/blob/main/supply-chain/README.md)와 같다 (비밀번호 없는 실습용 키, 투명성 로그 없음 → 서명 시각은 증명 못 함, 검증은 `cosign.pub`만 있으면 오프라인으로 됨).

## 한 일

| | 전 | 후 |
|---|---|---|
| 베이스 이미지 | `python:3.12-slim` 태그 | 다이제스트 고정 |
| nginx · cloudflared | 태그 | 다이제스트 고정 |
| 파이썬 의존성 | 최상위만 `==` | 하위까지 해시 고정(26개 · 253해시), `--require-hashes` |
| 취약점 | 몰랐다 | SBOM(CycloneDX) → grype 스캔 → 서명 |

## 발견 → 수정 → 재측정 (실제로 한 것)

스캔이 **starlette 0.41.3**(fastapi 0.115.6 가 끌고 오는 하위 의존성)에서 High 3건을 찾았다: `FileResponse` Range 헤더 O(n²) DoS, `request.form()` 한도 무시 DoS, Windows UNC 경로 SSRF(`StaticFiles`). 수정 버전은 있었지만 fastapi 가 starlette 를 묶고 있어 `fastapi 0.115.6 → 0.165.0`(starlette 1.10.0)으로 올렸다.

| | 파이썬 취약점 | High |
|---|---|---|
| fastapi 0.115.6 | 14건 | 3건 |
| fastapi 0.165.0 | **7건** | **0건** |

starlette 가 1.0 메이저로 바뀌는 큰 도약이라 **기존 테스트 26개가 그대로 통과하는지**를 확인했다(통과). 이 서버는 시연 때 cloudflared 터널로 인터넷에 노출되므로 DoS 항목은 의미가 있었다. 실제로 `FileResponse`·`StaticFiles`·`request.form()`을 쓰는지는 확인하지 않았다 — 쓰지 않는다면 이 3건은 실제 위험이 아니었을 수 있다.

## 남은 것 (숨기지 않는다)

- (2026-12-10) 베이스 이미지(`python:3.12-slim` 고정본)에 수정 가능한 High 가 새로 생기면 게이트가 막는다. Dockerfile 에 그 패키지만 고친 버전으로 올리는 줄이 있고(openssl · libzstd1 · glibc), 베이스가 그 버전 이상을 담으면 지운다. 최신 다이제스트가 같은 이미지면 다이제스트 갱신으로는 풀리지 않는다.
- 전체 232건 중 212건은 베이스 이미지의 OS 패키지이고 **수정 버전이 없다.** 다이제스트로 고정했으므로 베이스 이미지 패치가 자동으로 들어오지 않는다 — 갱신은 새 다이제스트를 반영하고 로그를 다시 만든다.
- 파이썬: 베이스 이미지의 `pip 25.0.1`. (운영 이미지에 섞여 있던 `pytest 8.3.4` 는 2026-12-01 에 런타임 · 시험 의존성을 나눠 뺐다 - 개발 문서 3.51)
- **단계 8의 나머지는 안 했다**: 펌웨어(Arduino 라이브러리) SBOM, CI 빌드 서명, 서명된 펌웨어 업데이트만 적용.
- 스캐너 심각도는 악용 가능성이 아니다. 평가하지 않았다.
- 서버 이미지에는 이제 `tests/` 가 없다. 서버 시험은 `requirements-dev.lock` 으로 설치한 환경(CI)이나 `server/` 를 마운트한 컨테이너에서 돌린다.
- 직접 의존성 평가표: `python supply-chain/dep_eval.py` → `docs/data/dep_eval.md` (3.51)

실행 로그: [`run_log.txt`](run_log.txt) (재스캔 후).

## CI 서명 (cosign keyless, 2026-12-03)

`security.yml` 의 `sign` 작업이 main 푸시 때 SBOM · 취약점 결과 · 최신 펌웨어 manifest 를 서명하고(`*.bundle`, 아티팩트 `signed`), 바로 이어 **이 워크플로 · main** 이 서명한 것만 통과하도록 검증한다. 개인키가 없어 "키 분실 · 키 교체" 사고(펌웨어 v2 → v3)가 이 서명에는 생기지 않는다.

- **장치 신뢰 체계는 안 바뀌었다.** 장치는 여전히 펌웨어에 박힌 ECDSA 공개키로만 검증한다. cosign 서명은 장치가 확인하지 않는다 - 산출물이 어느 저장소 · 워크플로 · 시각에 만들어졌는지를 사람이 확인하는 용도다.
- 이전에 "서명 시각은 증명 못 함"이던 한계 중 시각은 투명성 로그(Rekor)로 풀린다. 대신 **서명 사실(저장소 이름 · 워크플로 경로)이 공개 로그에 남는다**(이 레포는 공개).
- 못 한 것: 서버 컨테이너 이미지는 레지스트리에 올리지 않아 이미지 자체는 서명하지 않는다(SBOM · 취약점 결과만). 첫 실행 결과는 Actions 에서 확인한다 - 이 PC 에서는 실행하지 못했다.
- 사람이 검증하려면: `cosign verify-blob --bundle X.bundle --certificate-identity https://github.com/zeldaim/reservoir-rtu-lab/.github/workflows/security.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com X`

## 보강 5가지 (2026-12-10 · 파이썬 공급망 보안 심포지엄 이후)

모두 표준 라이브러리만 쓰는 스크립트이고 시험은 `test_supply_chain_tools.py` (CI 의 `supply-chain` 시험 묶음에 자동으로 들어간다).

| # | 하는 일 | 도구 | CI | 실제 데이터로 확인한 것 |
|---|---|---|---|---|
| 1 | 라이브러리가 모두 PURL 로 식별되는지(없으면 **실패**) | `purl_check.py` | `supply-chain` | 커밋된 서버 SBOM: 라이브러리 116개 중 116개(deb 87 · pypi 29) |
| 2 | 사람이 검토한 예외(`waivers.json`)를 **OpenVEX** 로 내보냄 | `vex.py` | `third-party` | 단위 시험 + **실제 Trivy 0.77.0 이 이 문서를 받아들여 Critical 1 · High 25 를 억제**(postgres 파생 이미지 SBOM). grype 는 아직 |
| 3 | 같은 SBOM 을 grype · Trivy 로 스캔해 서로 다른 발견을 모아 보여 줌(**보고만**) | `scanner_crosscheck.py` | `supply-chain` | 단위 시험 + 실제 비교(커밋된 서버 이미지 SBOM 을 Trivy 0.77.0 에 넣어 커밋된 grype 결과(DB 2026-11-25)와 대조: 둘 다 40 · grype 만 192(수정 버전 있음 14) · Trivy 만 3(전부 Low) · 같은 발견인데 심각도 다름 20 · **수정 가능한 Critical/High 를 한쪽만 찾은 것 0건**). DB 날짜가 달라 같은 날 비교는 아님 |
| 4 | 설치 **전에** 잠금 파일을 OpenSSF malicious-packages 와 대조(알려진 악성이면 **실패**). `pre-block` 이 통과해야 이미지 빌드(`supply-chain` · `third-party`)와 서명(`sign`)이 시작된다(`needs`) | `malicious_check.py` | `pre-block` | 실제 목록 12,144개 파일(이름 12,143개) 대 이 레포 고정 의존성 73개 → 통과. 목록에서 뽑은 대조군은 차단 2건 · 참고 1건으로 정확히 나옴 |
| 5 | 다시 스캔한 결과를 커밋된 기준선과 비교(새 Critical/High · 사라진 것 · SBOM 구성요소 변화, **보고만**) | `rescan_diff.py` | `supply-chain` | 같은 파일끼리 비교해 변화 0 확인 |

주 1회 재스캔(월요일 스케줄)은 원래 있었다. 새로 한 것은 그 결과를 기준선과 **비교해서** 남기는 것이다.

### 설계에서 일부러 한 것

- **VEX 는 새 판단을 만들지 않는다.** 이미 게이트가 인정한 예외(패키지 + 이미지 안 위치 + 이유 + 만료일)만 내보내고, 예외마다 사람이 고른 OpenVEX 정당화(`vex_justification`)가 없으면 오류로 멈춘다. 만료된 예외는 VEX 에서도 빠진다. `affected` 문장은 만들지 않는다.
- **교차검증은 판정이 아니라 사람이 볼 목록이다.** 한쪽만 찾았다고 오탐은 아니다. 배포 게이트는 여전히 grype 결과만 본다 - Trivy 만 찾은 수정 가능한 Critical/High 는 게이트를 통과한다. 그 건수를 `--strict` 로 막을 수 있지만 CI 에서는 켜지 않았다(스캐너 잡음으로 CI 가 빨개지는 것을 피함). 켤지는 실제 결과를 몇 번 본 뒤에 정한다.
- **검사가 비어서 통과하지 않는다(fail closed).** 악성 목록이 비었거나 일부 파일을 못 읽었을 때, 잠금 파일에서 고정 의존성을 하나도 못 읽었거나 `-e` · `name @ url` · `>=` 처럼 읽지 못한 줄이 있을 때, SBOM 에 라이브러리가 0개일 때 모두 실패(종료 코드 2 또는 1)한다.
- **재검증 비교는 "수정 버전이 새로 나온 것"도 센다.** 같은 취약점이 "수정 없음" → "수정 있음"으로 바뀐 것이 가장 조치하기 쉬운 변화인데, 새 발견만 세면 놓친다.

### 한계 (숨기지 않는다)

- **VEX 의 범위는 게이트 예외보다 넓다.** 게이트 예외는 패키지 + 이미지 안 위치지만 OpenVEX 는 위치를 표현하지 못해 패키지(PURL) 단위로 나간다. 같은 PURL 이 이미지의 다른 위치에도 있으면 스캐너가 그것도 `not_affected` 로 볼 수 있고, 문서를 받는 쪽이 같은 PURL 의 다른 이미지에 적용할 수도 있다(위치는 `impact_statement` 에만 적는다). 이 문서는 해당 이미지의 것으로만 쓴다. 게이트와 같은 심각도(Critical/High)만 내보낸다.
- **VEX 를 grype 가 받아들이는지(`grype --vex`)는 확인하지 못했다.** grype 취약점 DB 를 풀 디스크가 없었다. 대신 Trivy 로 확인했고 **처음 형태는 틀렸다**: 이미지 제품 + 하위 구성요소 형태는 Trivy 가 syft SBOM(루트에 PURL 이 없다)에서 적용하지 않아 억제가 0건이었다. 패키지 PURL 자체를 제품으로 낸 형태만 적용돼(Critical 1 · High 25 억제) 지금은 두 형태를 함께 낸다. 그 대가로 문서의 범위가 넓어진다(아래).
- **grype ↔ Trivy 비교는 같은 날 한 것이 아니다.** grype 쪽은 커밋돼 있던 2026-11-25 DB 결과이고 Trivy 는 2026-12-10 DB 라서 차이 일부는 DB 날짜 때문일 수 있다. grype 취약점 DB 를 풀 디스크가 없어 같은 날 비교는 못 했다. grype 만 찾은 192건은 대부분 수정 버전이 없는 Debian 항목이지만(수정 있음은 14건) **왜 Trivy 에는 없는지는 확인하지 않았다.** 게이트는 수정 가능한 것만 막으므로 '수정 가능한 Critical/High 를 한쪽만 찾은 것 0건'이 게이트 입장에서 의미 있는 숫자이고, 나머지 차이는 사람이 볼 목록이다.
- grype 는 이 SBOM 의 Go 바이너리에 대해 "함수 심볼이 없어 모듈 단위로 매칭하므로 오탐이 있을 수 있다"고 경고한다(2026-12-10 실행 로그). `waivers.json` 의 gosu(`stdlib`) 항목이 그 영향을 받는 종류인지는 확인하지 않았다.
- **CI 변경은 이 PC 에서 Actions 로 돌려 보지 못했다.** 워크플로 YAML 구문과 각 스크립트의 단독 실행만 확인했다. 첫 실행 결과는 Actions 에서 확인한다.
- 악성 사전 차단은 **이미 알려진** 악성 패키지만 막는다(새 악성 패키지 · 이름이 비슷한 패키지는 못 본다). pip 이외(apk · deb, Arduino 라이브러리)는 대상이 아니다.
- **펌웨어 SBOM(`firmware/*.sbom.cdx.json`)에는 PURL 검사를 적용하지 않았다.** 서명된 산출물이라 바꾸면 서명 · 시험이 깨지고, Arduino 라이브러리처럼 패키지 생태계가 없는 항목은 정직한 PURL 이 없다.
- 서버 SBOM 에서 PURL 이 없는 것은 syft 가 바이너리에서 찾은 `Simple Launcher` 6개(application)와 운영체제 항목뿐이다(목록으로만 남긴다).
