# RTU 일일 보안 보고서 2026-12-01

**상태: 주의** · 주의 상태 유지

## 상태 이유 (코드 규칙)

- [주의] 운영 커널이 실제 악용된 커널 CVE(KEV)에 해당한다 `E-KERNEL-KEV-AFFECTED` `E-KERNEL-VERSION`
- [주의] 근거를 못 가져온 출처가 1개 있다 - 그 부분은 판단하지 않았다 `M-SERVER`

## 핵심 수치

| 근거 | 항목 | 값 |
|---|---|---|
| `E-CI-TESTS-PASSED` | 통과한 시험 수 | 377 |
| `E-SEC-VULN-TOTAL` | 서버 이미지 알려진 취약점 전체 | 237 |
| `E-SEC-VULN-HIGH` | High | 82 |
| `E-SEC-VULN-FIXABLE-HIGH` | 수정 버전이 있는 Critical/High (배포 게이트 차단 대상) | 0 |
| `E-KERNEL-KEV-AFFECTED` | 운영 커널에 해당하는 KEV 커널 CVE | 2 |
| `E-API-COUNT` | API-BOM 의 API 수 | 10 |
| `E-API-UNAUTH` | 인증 없는 API 수 | 1 |
| `E-KISA-EVIDENCE` | 증거가 있는 KISA 항목 수 (118개 중) | 16 |
| `E-DEPS-OPEN-PRS` | 열린 Dependabot PR 수 | 3 |

## 서술 (검증을 통과한 문장만)

- 운영 커널이 실제 악용된 커널 CVE(KEV)에 해당하여 주의 상태가 유지됩니다. `E-KERNEL-KEV-AFFECTED` `E-KERNEL-VERSION`

## 다음 조치

- 운영 커널에 대한 보안 패치를 확인하고 적용해야 합니다. `E-KERNEL-KEV-AFFECTED` `E-KERNEL-KEV-TOTAL`

## 확인하지 못한 것

- `M-SERVER` RTU_SERVER_URL · RTU_OPERATOR_TOKEN · RTU_SITE 미설정 (서버 운영 근거 없음)

_엔진: local:qwen2.5:7b-instruct · 문장 2개 중 검증 거부 0개_
