# 소스코드 모음 (임베디드 · 인프라)

무인 배수지 원격감시 장치(RTU) 프로젝트의 구현 코드만 모았다. 자세한 설명은 구현 설명서 부록 C.

| 묶음 | 폴더 수 | 파일 수 |
|---|---|---|
| [임베디드](임베디드/README.md) | 7 | 118 |
| [인프라](인프라/README.md) | 11 | 208 |
| [문서](문서/ARCHITECTURE.md) | 근거 문서 7개 + 그림 | 개발문서 · 구현설명서가 근거로 드는 문서 |

합계 326개 파일.

## 넣지 않은 것 (시연 · 공격 재생 · 녹화 · 실험)

- `testbed/scenarios/*`
- `fieldbus/attack.py`
- `fieldbus/socketcan_demo.py`
- `fieldbus/test_attack_chain.py`
- `fieldbus/test_ids_attack.py`
- `fieldbus/live/combo.html`
- `embedded-security/tools/mutation_demo.py`
- `modbus/_metrics_demo.py`
- `modbus/_preview.py`
- `modbus/_shot.py`
- `modbus/scada_demo.py`
- `server/tools/bola_demo.py`
- `smartgrid/mqtt_security_demo.py`
- `docs/video/` (시연 영상 편집) · `tools/` (측정 · 문서 생성 도구) · `ml/` · `plant/` · `reports/` (분석 · 보고서)
- 비밀값 파일 (`rtu_secrets.py` · `secrets.h` · `.env`) 은 저장소에 없으므로 포함되지 않는다
- 코드 · 주석 안의 저장소 주소는 `<소스 저장소>` 로 가렸다
