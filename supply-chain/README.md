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
