# CTI Triage

CTI Triage는 여러 CTI/OSINT/유출 증거를 로컬에서 정리해, 보안팀과 경영진이 바로 이해할 수 있는 위험도와 보고서로 바꾸는 도구입니다.

이 프로젝트의 핵심 방향은 "모든 외부 채널을 직접 긁는 만능 크롤러"가 아닙니다. 이미 확보한 증거 파일과 신뢰할 수 있는 수집 도구의 export를 받아 **증거 기반 보고서**를 만들고, 증거가 아직 부족한 경우에는 사용자가 명시적으로 선택한 입력 채널을 통해 첫 evidence set을 만들 수 있게 하는 것입니다.

## 무엇을 할 수 있나

- CSV, JSON, STIX, MISP, OTX, sn0int export에서 IoC를 추출합니다.
- 도메인, URL, IP, 이메일, 해시, CVE를 정규화하고 중복을 줄입니다.
- allowlist, age, reputation 기준으로 노이즈를 줄입니다.
- LLM 없이도 동작하는 휴리스틱 점수와 심각도를 계산합니다.
- 유출 계정, 텔레그램 정황, 피싱 도메인, 소스코드 노출, 외부 노출 서비스 같은 증거를 보고서로 정리합니다.
- Section 1/2/3 형식의 한국어 외부 노출 보고서를 생성합니다.
- 필요할 때만 LLM enrichment를 켤 수 있으며, 기본값은 비활성화입니다.
- 증거가 아직 없을 때는 seed-only baseline report로 범위, 수집 공백, 추천 입력 채널을 정리합니다.

## 증거가 아직 없다면

CTI Triage는 증거 파일이 있을 때 가장 정확하지만, 초기 진단이 막히지 않도록 다음 방향의 opt-in 입력 채널을 제품 계획에 둡니다.

- 도메인, IP, 이메일, 조직명, 브랜드명 같은 seed를 입력합니다.
- 로컬 export 폴더, MISP/OpenCTI/STIX, sn0int/Amass/Subfinder/ProjectDiscovery 결과, Shodan/Censys/urlscan/VirusTotal/GitHub export를 선택적으로 가져옵니다.
- 각 입력은 `RawIoC` 또는 `ExposureEvidence`로 변환한 뒤 기존 로컬 스코어링과 보고서 생성 흐름에 합류합니다.
- 네트워크 호출, 외부 API, LLM은 기본 비활성화이며 명시적으로 켠 경우에만 사용합니다.

즉, 목표는 "자동 크롤러"가 아니라 "seed 또는 evidence에서 시작하는 로컬 우선 CTI exposure workbench"입니다.

Seed-only baseline report:

```powershell
python -m cti_triage baseline --domain example.com -o markdown
python -m cti_triage baseline --ip 203.0.113.10 --email security@example.com -o json
```

## 왜 필요한가

내부 보안 시스템은 내부 로그와 통제 지점에 강하지만, 외부 유출 채널, 사칭 도메인, 공개 저장소, 텔레그램/다크웹 정황, 외부 노출 서비스는 놓칠 수 있습니다.

이 도구는 외부에서 확인된 증거를 한곳에 모아 다음 질문에 답하도록 돕습니다.

- 현재 어떤 계정, 자산, 도메인, 서비스가 노출되었는가?
- 어느 출처에서 확인되었고 신뢰도는 어느 정도인가?
- 지금 가장 먼저 조치해야 할 것은 무엇인가?
- 미조치 시 어떤 추가 피해 시나리오가 현실적인가?
- 경영진에게 어떤 표와 문장으로 설명해야 하는가?

## 기본 사용법

IoC triage:

```powershell
python -m cti_triage -f fixtures\sample_feed.json -o json
```

외부 노출 증거 보고서:

```powershell
python -m cti_triage exposure example.com -f fixtures\sample_exposure.json -o markdown
```

IoC 파일을 외부 노출 보고서의 인프라/자산 섹션에 합류:

```powershell
python -m cti_triage exposure example.com --ioc-file fixtures\sample_feed.json --parser json -o markdown
```

서버 실행:

```powershell
python -m cti_triage serve
```

브라우저에서 열기:

```text
http://127.0.0.1:8080/
```

## API

IoC 빠른 분석:

```http
POST /api/triage?format=json
```

Seed-only baseline report:

```http
POST /api/baseline?format=json
POST /api/baseline?format=markdown
```

외부 노출 증거 보고서:

```http
POST /api/exposure?target=example.com&format=json
POST /api/exposure?target=example.com&format=markdown
```

외부 노출 증거 파일 업로드:

```http
POST /api/exposure/upload?format=json
```

외부 노출 증거와 IoC 파일을 한 번에 분석:

```http
POST /api/exposure/analyze?format=json
```

보고서 저장:

```http
POST /api/exposure/analyze?format=json&save=true
GET /api/exposure/history?target=example.com
GET /api/exposure/history/{report_id}
GET /api/exposure/history/{old_id}/diff/{new_id}
```

저장은 명시적으로 `save=true`를 지정한 경우에만 수행됩니다.

## 입력 데이터 예시

외부 노출 증거 JSON:

```json
{
  "evidence": [
    {
      "evidence_type": "credential_leak",
      "target_domain": "example.com",
      "affected_identity": "admin@example.com",
      "secret_type": "password",
      "secret_value": "AdminPassword123!",
      "source_category": "darkweb",
      "source_name": "sample_darkweb_feed",
      "observed_at": "2026-04-14T09:00:00+00:00",
      "confidence": 0.9,
      "tags": ["plaintext_password", "admin"]
    }
  ]
}
```

비밀값은 보고서에서 자동 마스킹됩니다.

## 결과물

보고서는 다음 구조로 생성됩니다.

- Section 1. 현재 확인된 피해 및 노출 현황
- Section 2. 미조치 시 예상되는 추가 피해
- Section 3. CTI 분석의 필요성

보고서 문장은 입력된 증거에 근거해서만 작성됩니다. 증거가 없는 침해 사실은 단정하지 않습니다.

## UI/UX 방향

현재 서버 UI는 비개발자도 첫 화면에서 바로 이해할 수 있도록 작업 흐름 중심으로 구성합니다.

- 첫 화면에는 "무엇을 넣으면 무엇이 나오는지"를 즉시 보여줍니다.
- 사용자는 `도메인`, `증거 파일`, `IoC 파일`만 넣으면 됩니다.
- 증거 파일과 IoC 파일을 한 번에 넣어 Section 1/2/3 보고서를 만들 수 있습니다.
- 결과는 "핵심 위험", "즉시 조치", "증거 표", "보고서 다운로드" 순서로 보여줍니다.
- 기술 용어는 보조 설명으로 낮추고, 조치 중심 문장을 우선합니다.
- CTI 분석가용 상세 데이터와 경영진용 요약을 탭으로 분리합니다.
- 모든 민감정보는 기본 마스킹하고, 원문 보기에는 권한/경고를 둡니다.

좋은 첫 화면은 대시보드가 아니라 작업 흐름입니다.

```text
1. 대상 도메인 입력
2. 증거 파일 업로드
3. 분석 실행
4. 핵심 위험 확인
5. 보고서 생성
```

UI 파일은 유지보수를 위해 다음처럼 분리되어 있습니다.

```text
cti_triage/web/templates/dashboard.html
cti_triage/web/static/dashboard.css
cti_triage/web/static/dashboard.js
```

## 자체 데이터셋이 없다는 한계

현재 이 프로젝트는 대형 SaaS처럼 자체 다크웹/스틸러 로그/텔레그램 데이터셋을 보유하지 않습니다. 이 약점은 다음 방식으로 보완해야 합니다.

- 고객이 이미 보유한 MISP, OpenCTI, SIEM, EDR, GitHub search, Shodan/Censys export를 흡수합니다.
- 외부 수집기는 opt-in connector로 붙이고, 기본 제품은 증거 기반 보고서 엔진으로 유지합니다.
- MSSP/컨설팅 워크플로우처럼 "수집은 여러 도구가 하고, 판단/보고서는 CTI Triage가 한다"는 포지션을 잡습니다.
- 장기적으로는 고객별 로컬 evidence lake를 쌓아 자체 히스토리와 변경 탐지 기능을 만듭니다.

## CTI 제품으로 확장한다면

확장 가능성은 있습니다. 다만 순서는 중요합니다.

1. Evidence schema와 보고서 품질을 안정화합니다.
2. API와 UI를 비개발자 친화적으로 정리합니다.
3. MISP/OpenCTI/Shodan/GitHub 같은 합법적 connector를 opt-in으로 붙입니다.
4. 고객별 로컬 히스토리, diff, recurring report, alert를 추가합니다.
5. 이후에야 지속 모니터링과 데이터 파트너십을 검토합니다.

제품 포지션은 다음이 적합합니다.

> Local-first evidence reporting layer for CTI, OSINT, exposure, and breach investigation teams.

## 검증

```powershell
python -m compileall cti_triage tests
python -m cti_triage exposure example.com -f fixtures\sample_exposure.json -o markdown
python -m cti_triage exposure example.com --ioc-file fixtures\sample_feed.json --parser json -o markdown
```

`pytest`는 개발 환경에 설치되어 있을 때 실행합니다.

```powershell
python -m pytest
```

## 문서

- [AGENTS.md](AGENTS.md): 이 저장소에서 코딩 에이전트가 따라야 할 작업 규칙
- [PLANS.md](PLANS.md): 현재 제품 정의와 단계별 실행 계획
- [SECURITY.md](SECURITY.md): 민감정보, 업로드, 외부 API/LLM, 히스토리 저장 보안 원칙
- [TESTING.md](TESTING.md): 현재 코드 기준 검증 명령과 테스트 범위
- [ARCHITECTURE.md](ARCHITECTURE.md): 현재 코드 구조, 책임 경계, API/UI 확장 방향
- [SOLUTION_ASSESSMENT.md](SOLUTION_ASSESSMENT.md): 제품 전략, 시장성, 로드맵
- [OPEN_SOURCE_REFERENCES.md](OPEN_SOURCE_REFERENCES.md): 참고/연동 대상 OSINT/CTI 오픈소스와 라이선스 전략
