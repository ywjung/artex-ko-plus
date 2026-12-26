<div align="center">

<img src="docs/guide-images/aegisloop-hero-20261031.png" alt="AegisLoop — Discover · Hunt · Validate" width="100%">

**취약점 발견부터 방어 검증·침해 조사·자율헌팅까지**

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

[빠른 시작](#빠른-시작) · [서버에 설치해 팀이 함께 쓰기](#서버에-설치해-팀이-함께-쓰기) · [화면으로 보기](#실제-화면으로-보는-조사-흐름) · [자율헌팅](#defensive-자율헌팅) · [문서](#사용-범위와-문서)

</div>

AegisLoop는 ARTEX의 [한국어판 artex-ko](https://github.com/jiwoochris/artex-global)를 기반으로 한 보안 검증 프로젝트입니다. 허가된 자산에서 찾은 취약점을 출발점으로 공격·탐지 시나리오를 설계하고, 실제 실행 로그로 탐지·차단 여부를 검증하며, 과거 로그에서 관련 행동을 조사합니다. 별도의 Defensive 자율헌팅은 입력한 취약점·공격 기법을 조사하고 허용한 Splunk·OpenSearch 로그에서 관련 근거를 찾습니다.

## 전체 기능 한눈에 보기

허가된 자산에서 시작하는 흐름과 공개 위협 동향에서 시작하는 흐름, 두 가지가 있습니다. AI 기능은 **시스템 → LLM**에 등록한 모델을 씁니다([모델 선택](#모델-선택과-출력-언어)).

```mermaid
flowchart TB
    scope["허가된 자산·범위"] --> offensive["Offensive<br/>탐색·취약점 진단"]
    offensive --> finding["취약점·재현 근거"]
    finding --> defensive["Defensive<br/>공격·탐지 시나리오"]
    defensive --> validation["방어 검증<br/>재진단·감사/경보 대조"]
    validation --> loop["Closed-loop<br/>개선 전후 비교·재검증"]
    finding --> investigation["침해 조사<br/>과거 로그·AI 근거 분석"]

    feeds["CISA KEV·보안 RSS<br/>자동 수집"] --> reports["위협 동향 리포트<br/>자산 제품명 단서"]
    reports --> review["담당자 검토<br/>허용 로그 범위 확인"]
    review --> hunt["자율헌팅<br/>리서치·시나리오·로그 헌팅·근거 판정"]
    finding -. "취약점 직접 입력" .-> review
```

## 모델 선택과 출력 언어

**시스템 → LLM → 새로 만들기**에서 모델 연결을 직접 선택할 수 있습니다. 화면에서 제공하는 형식은 **Anthropic**, **OpenAI (Chat Completions)**, **OpenAI (Responses API)**, **Ollama (로컬)**, **Ollama (원격 서버)**, **Amazon Bedrock (Converse · 범용)**, **OrcaRouter Cyber Inference**입니다. 프로필마다 모델 ID와 연결 주소를 지정할 수 있으며, 여러 프로필을 저장해 작업의 **LLM 설정 체인**에서 선택할 수도 있습니다.

![새 프로필의 LLM 제공자 선택 목록](docs/guide-images/llm-model-selection-20261220.jpg)

아래는 로컬 환경에 **이미 저장된** Ollama와 Amazon Bedrock 프로필의 화면입니다. 두 프로필 모두 캡처 시점에 `정상`으로 표시됐으며, 인증 정보는 이미지에 포함하지 않았습니다.

![저장된 Ollama·Bedrock 프로필 상태](docs/guide-images/llm-ollama-bedrock-status-20261026.jpg)

1. Bedrock은 **Amazon Bedrock (Converse · 범용)**을 선택하고 해당 리전의 Runtime URL(예: `https://bedrock-runtime.ap-northeast-2.amazonaws.com`), 계정에서 사용할 수 있는 모델 ID 또는 추론 프로필 ID/ARN, **Amazon Bedrock API 키**를 입력합니다. 모델 목록은 자동 조회하지 않습니다. 모델의 직접 호출이 on-demand를 지원하지 않으면 AWS가 요구하는 추론 프로필 ID/ARN을 사용해야 합니다. 특정 모델 계열로 고정되지 않으며, 실제 Converse 지원 여부와 호출 권한은 연결 테스트에서 확인합니다.
2. 허가된 보안 검증 작업을 [OrcaRouter](https://www.orcarouter.ai)로 라우팅하려면 **OrcaRouter Cyber Inference**를 선택합니다. 연결 주소는 `https://api.orcarouter.ai/v1`, 인증은 `sk-orca-…` API 키이며, **모델**은 고정 목록이 아니라 해당 주소의 실시간 카탈로그에서 채워집니다. 기본값은 `orcarouter/auto`, 보안 팀 권장 모델은 `orcacyber-ultra-1.0`·`orcacyber-zero-1.5`입니다. 자세한 내용은 [OrcaRouter 프로필 안내](docs/ORCAROUTER_PROVIDER_KO.md)를 참고하세요.
3. 별도 PC의 모델 서버는 **Ollama (원격 서버)**를 선택하고 서버 URL·인증 방식·동시 요청 수·대기 및 응답 제한을 지정합니다. **서버 상태 확인**은 모델 목록과 로드 상태만 조회하고, **응답 테스트**는 실제 모델을 호출합니다.
4. **연결 테스트**로 실제 응답을 확인한 다음 저장하고, 전역에서 사용할 프로필은 **활성으로 설정**합니다. 작업에 LLM 설정 체인을 지정했다면 그 작업의 선택을 별도로 확인합니다.

API 키, 계정별 ARN, 실제 요청·응답에 포함된 민감 정보는 README·증적·Git 기록에 넣지 마세요. 진단과 AI 기능의 응답 품질·언어·사용량은 등록한 모델에 따라 달라집니다. 작업 목표에 원하는 출력 언어를 명시하고 생성된 시나리오와 조사 결과를 원본 근거와 대조하세요. AI 침해 조사를 시작하면 선택한 취약점 근거와 로그 발췌가 설정한 모델 공급자에게 전송될 수 있습니다.

이번 공개 소스의 빌드·테스트·비밀값 제외 확인 범위는 [배포 검증 증적](docs/RELEASE_EVIDENCE_KO.md)에 기록했습니다. 분석·대응 개선이 실제 조사에 만드는 차이는 같은 조건으로 끝까지 돌린 두 실제 작업(개선 전 #1, 개선 후 #2)을 비교해 [분석·대응 개선 전후 근거](docs/IMPROVEMENT_EVIDENCE_KO.md)에 수치로 정리했습니다(2026-12-24 갱신).

## Offensive 진단 실행

**Offensive → 진단 현황**에서 저장된 작업·취약점 현황을 보고, 실제 진단은 **Offensive → 작업 → 새 작업**에서 시작합니다. 필수 입력은 **설명**과 **목표**입니다. 필요하면 작업 단위 자산 허용·차단 규칙, LLM 설정 체인, 작업 타임아웃을 지정합니다. 로그인해야 보이는 기능과 사용자 사이의 권한을 시험하려면 **시험 계정**을 넣습니다([시험 계정](docs/SCREEN_GUIDE_KO.md#시험-계정)).

1. 왼쪽 **Offensive → 작업**을 누르고 목록 오른쪽 위 **새 작업**을 엽니다.
2. 오른쪽 입력창의 **설명**에 대상 주소와 허가 범위(예: 로컬 실습 `http://vuln-bank-target:8080`의 `/api/ai/chat/anonymous`), **목표**에 확인할 질문과 필요한 요청·응답 근거를 적습니다.
3. **작업 단위 자산 차단 / 허용 규칙 → 규칙 추가**에서 허가된 대상만 **허용**하고, **LLM 설정 체인**을 확인합니다. **고급 설정 → 작업 타임아웃(분, 선택)**에 실행 시간 상한을 입력합니다.
4. 맨 아래 **생성**을 누르면 진단이 시작됩니다. 목록에서 새 작업을 열어 **세션 → 탐색 경로 → 취약점** 순서로 진행과 근거를 확인하고, 취약점 행의 **상세**로 이동합니다.

```mermaid
flowchart LR
    A["허가 대상·범위·목표 입력"] --> B["작업 생성"]
    B --> C["Planner 목표 분해"]
    C --> D["Worker 조사·도구 기록"]
    D --> E["자산·사실·취약점 근거 확인"]
    E --> F["취약점 상세에서 방어 검증으로 연결"]
```

### Offensive 엔진

[ARTEX Global README의 엔진 구조](https://github.com/jiwoochris/artex-global/blob/main/README.md#system-architecture)를 기준으로, 한 작업의 `plannerLoop`와 여러 Worker가 자산 그래프와 작업별 탐색 그래프를 공유합니다. Planner가 새 탐색 방향을 의도(intent)로 등록하면 Worker가 허가 범위에서 한 의도를 실행하고 근거를 기록합니다. 그래프 변화가 다시 Planner를 깨워 다음 방향을 판단하게 합니다.

```mermaid
flowchart LR
    G["목표·허가 범위"] --> P["Planner: 다음 탐색 의도"]
    P --> Q["의도 대기열"] --> W["Worker ×N: 도구 실행·근거 기록"]
    W --> A[("자산 그래프")]
    W --> E[("탐색 그래프")]
    A --> P
    E --> P
    H["MainAgent: 사람의 질문·개입"] --> E
```

| 구성 | 맡은 일 | 다음 단계에 남기는 것 |
|---|---|---|
| Goals | 작업 목표와 범위를 탐색 가능한 목표로 분해 | 목표·범위 |
| Planner | 그래프의 현재 근거와 진행 상태를 읽고 필요한 의도만 배정 | 의도 대기열 |
| Worker | 의도 하나를 맡아 실제 도구를 실행하고 결과를 기록 | 자산·사실·취약점과 실행 과정 |
| MainAgent | 사람이 진행 중 질문하거나 힌트를 남기는 경로 | 대화·힌트와 작업 문맥 |

자산 그래프는 발견한 대상을, 탐색 그래프는 이 작업에서 무엇을 확인했는지를 보존합니다. 실행 과정과 목표 충족 여부를 확인해야 하며, 작업 종료만으로 취약점이 증명되지는 않습니다.

작업 상세의 **세션·탐색 경로·취약점**에서 진행 과정과 근거를 검토합니다. 작업이 끝났다는 상태만으로 취약점 확인이나 진단 범위 전체의 안전성을 판단하지 않습니다. 아래 취약점 #10 화면은 현재 흐름의 대표 결과 한 건이며, 새 설치에서 자동으로 생성되는 기록은 아닙니다.

입력 예시, 실행 중 확인할 항목, 결과 판독 기준은 [Offensive 진단 가이드](docs/OFFENSIVE_DIAGNOSIS_KO.md)에 정리했습니다.

## 실제 화면으로 보는 조사 흐름

아래 이미지는 **2026년 10월 26일 격리된 VulnBank 실습**의 취약점 #10 결과를 다시 캡처한 것입니다. 새 설치에 이 진단 기록이나 Splunk 로그가 함께 설치되지는 않습니다. 실제 PIN·JWT·응답 원문은 공개 캡처에서 제외했습니다. 전체 조작 순서는 [취약점 → 방어 검증 → 침해 조사 사용 설명서](docs/FINDING_DEFENSE_INVESTIGATION_KO.md)에 있습니다.

### 1. 취약점 근거 확인

Offensive의 ARTEX 작업이 기록한 취약점에서 대상 자산, 경로, 설명과 재현 근거를 확인합니다. 이 정보가 방어 시나리오의 입력입니다. 작업 완료나 후보 발견만으로 악용 성공을 확정하지 않습니다.

![취약점 #10의 요약과 독립 재검증 결과](docs/guide-images/diagnosis-finding-10-20261026.jpg)

### 2. 방어 검증

**AI 시나리오 생성**은 취약점 근거로 공격 흐름과 구간별 탐지 설계를 만듭니다. 이 단계에는 로그 연결이 필요하지 않습니다. 각 구간에서 장비 후보, 필요한 로그·필드, 탐지 조건과 탐지 규칙 **초안**(Splunk는 SPL, OpenSearch는 Sigma)을 검토한 뒤 필요한 내용을 방어 계획에 복사해 저장합니다. 장비가 실제 배치됐는지, 로그가 연동됐는지는 실제 환경에서 확인해야 합니다.

다음으로 허가된 범위에서 ARTEX 재검증을 실행하고, 해당 실행의 감사·경보 로그를 파일 또는 저장된 로그 연결(Splunk·OpenSearch)로 연결합니다. 화면은 **취약점 재현**, **증거 기반 탐지**, **로그로 확인한 차단**을 각각 표시합니다. 규칙 초안은 자동으로 실행하거나 SIEM 정책으로 배포하지 않습니다.

![취약점 #10의 재현과 로그 기반 탐지·차단 판단 불가](docs/guide-images/defense-finding-10-20261026.jpg)

이 실습에서 재진단은 취약점을 재현했지만, 연결된 감사로그와 경보가 각각 0건이어서 탐지·차단은 **판단 불가**입니다. 취약점 재현을 방어 실패나 탐지 성공으로 해석하지 않습니다.

### 3. 침해 조사

**로그 근거 준비 → AI 조사 → 결과 확인** 순서로 진행합니다. 먼저 파일을 등록하거나 저장된 로그 연결(Splunk·OpenSearch)에서 대상·기간·경로와 인덱스 범위를 지정해 과거 로그를 조회합니다. 준비된 근거를 확인한 뒤 AI 조사를 명시적으로 시작합니다. 결과의 관측, 추정, 미확인 항목을 나눠 읽고 인용 표시에서 원본 이벤트를 대조합니다.

![취약점 #10의 과거 로그 조사에서 추가 로그 필요 판정](docs/guide-images/investigation-finding-10-20261026.jpg)

저장된 7일 조회는 대상 이벤트 0건이었고 AI 조사는 **추가 로그 필요**로 종료됐습니다. 이는 과거 침해가 없었다는 증명이 아닙니다. 조사 대상과 실습 로그 수집기 대상이 다른 점도 [배포 검증 증적](docs/RELEASE_EVIDENCE_KO.md)에 구분해 기록했습니다.

## Defensive 자율헌팅

**Defensive → 자율헌팅**에서 취약점 이름·CVE·공격 기법을 입력하고, 검색 권한이 있는 로그 연결(Splunk 또는 OpenSearch)과 조사할 로그 유형, 대상 자산, 과거 시간 범위를 지정합니다. 실행 전 조회 범위를 확인하면 네 엔진이 **리서치 → 공격·탐지 시나리오 → 로그 헌팅 → 근거 판정** 순서로 진행합니다. 상단 엔진 상태를 누르면 해당 결과 탭으로 이동할 수 있고, 실행 이력에서 결과를 다시 보거나 중지·내보내기할 수 있습니다.

자율헌팅은 취약점 상세의 **AI 시나리오 생성** 및 위 **취약점 → 방어 검증 → 침해 조사** 흐름과 별도입니다. 로그 조회는 지정한 연결·로그 유형·자산·기간 안에서 읽기 전용으로 실행합니다.

### 자동 위협 동향에서 헌팅 시작

로그인 후 **Defensive → 자율헌팅 → 위협 동향**에서 CISA KEV와 보안뉴스·데일리시큐·BleepingComputer·The Hacker News의 공개 피드를 바탕으로 만든 리포트를 볼 수 있습니다. 서버가 15분마다 수집하며, 화면에서 검색과 **KEV / CVE 보도 / 보안 동향** 필터로 후보를 좁힐 수 있습니다. 리포트를 선택하면 요약, 헌팅 검토 이유, 원문 출처와 등록 자산의 제품명 일치 단서를 확인할 수 있습니다. 제품명 일치는 영향 버전·설정이나 실제 취약 상태를 확정하지 않습니다.

**이 리포트로 헌팅 설정**을 누르면 조사 주제와 공개 참고 URL이 채워집니다. 자산 단서가 있으면 해당 자산을 대상 입력에 사용할 수 있습니다. 담당자가 **헌팅 작업**에서 로그 연결·로그 유형·대상·기간을 검토하고 읽기 전용 조회 범위를 확인한 뒤 실행합니다. 동향 수집만으로 로그 조회나 헌팅이 자동 시작되지는 않습니다.

![자동 수집된 위협 동향을 목록과 상세에서 검토하는 자율헌팅 화면](docs/guide-images/screen-hunting.jpg)

### 자율헌팅 엔진

Offensive의 Planner·Worker 실행기와 독립된 네 단계입니다. 공개 자료의 주장, AI가 만든 가설, 로그의 원본 이벤트, 최종 판정을 각각 구분해 저장합니다.

```mermaid
flowchart LR
    I["취약점·기법 + 허용 로그 범위"] --> R["Research: 공개 원문 확인"]
    R --> S["Scenario: 공격 가설·탐지 질문"]
    S --> H["Hunting: 연결 로그 읽기 전용 조회"]
    H --> V["Verification: 원문·범위·필드 검증"]
    R --> D[("출처·실행 이력")]
    S --> D
    H --> D
    V --> D
```

| 엔진 | 맡은 일 | 다음 단계에 남기는 것 |
|---|---|---|
| Research | 공개 원문을 가져와 관련성과 출처·발췌 해시 확인 | 출처에 연결된 조사 주장 |
| Scenario | 출처를 바탕으로 최대 4개의 공격 가설과 탐지 질문 설계 | 필수 필드·정상 대안·판정 기준 |
| Hunting | 허용한 로그 연결(Splunk·OpenSearch)·자산·기간·로그 유형에서 조사 | 조회 범위·원본 이벤트·근거 참조 |
| Verification | 원본 참조·허용 범위·필수 필드를 검증하고 정상 대안을 함께 표시 | 관측·미관측·자료 부족 및 남은 확인 사항 |

#### 실제 php2shell 조사 증적

아래는 **2026년 10월 24일 로컬 실습**에서 저장한 실제 LLM·Splunk 실행 화면입니다. 리서치와 시나리오는 완료됐지만 Splunk 헌팅은 실행 한도에 도달했고 근거 판정은 부분 결과입니다. 이 캡처 이후 화면의 옛 **경보·침해 조사** 진입 링크는 제거했습니다.

![실제 php2shell 자율헌팅 실행의 단계 상태와 부분 판정](docs/guide-images/autonomous-hunting-php2shell-20261024.jpg)

같은 날 저장한 별도 실행 #6에서는 공개 원문 **3건**, 가설 **4단계**, 허용 범위의 Splunk 원격 조회 **1회**를 기록했습니다. 결과는 `budget_exhausted`·`insufficient_data`였고 침해 영향은 확인되지 않았습니다. 실습 사전 조회의 `/healthz` **20건**은 정상 점검 요청일 수 있어 악용 근거로 승격하지 않았습니다. 원본 로그를 제외한 수치와 파일 해시는 [실행 가이드의 증적 기록](docs/AUTONOMOUS_HUNTING_KO.md#실제-실습-증적)에 남겼습니다.

연결 준비부터 결과 판독까지의 절차는 [자율헌팅 실행 가이드](docs/AUTONOMOUS_HUNTING_KO.md)를 참고하세요.

## 기능과 판단 기준

| 기능 | 입력과 동작 | 결과를 읽을 때 |
|---|---|---|
| 취약점 관리 | 위험 수용 이유와 만료일, 심각도별 조치 기한과 초과 알림, CVSS 3.1 점수, 변경 이력, 먼저 고칠 순서. CSV·JSON·Markdown·SARIF 2.1.0으로 내보내기 | 조치 기한의 기본값은 조직의 기준에 맞춰 바꿈 |
| ARTEX 취약점 진단 | 허가된 자산을 작업 범위로 지정하고 Planner·Worker가 조사 | 원본 요청·응답과 재현 근거를 확인 |
| 공격·탐지 시나리오 | 취약점 근거에서 AI가 단계별 공격 흐름, 장비·로그 후보, 탐지 규칙 초안(SPL 또는 Sigma) 생성 | 장비 배치와 로그 연동은 별도 확인 |
| 방어 검증 | ARTEX 재검증과 같은 실행의 감사·경보 파일 또는 Splunk·OpenSearch 로그를 연결. 정한 주기로 다시 검증해 탐지·차단이 약해지면 알림 | 재현·탐지·차단을 독립적으로 판정. 실행마다 모델 비용이 듦 |
| 침해 조사 | 지정한 자산·기간·경로의 로그를 준비하고 AI 조사 실행 | 관측·추정·자료 부족을 구분하고 원문 확인 |
| CVE 점검 | 이미지나 소스 폴더의 라이브러리를 알려진 취약점(CVE)과 맞춰 보고, 고칠 때마다 줄어드는 과정을 작업에 회차로 기록 | 0건은 점검한 날의 결과. 직접 쓴 코드의 취약점은 나오지 않음 |
| 작업 보고서 | 작업 하나의 취약점·검증·CVE 결과를 한 문서로 모아 화면에서 읽고, Markdown이나 웹 문서 파일로 내려받거나 PDF로 인쇄. OWASP WSTG 영역별 시험 범위와, 증거와 재현 단계를 뺀 외부 공유용 포함 | 재현 명령과 응답 원문이 들어 있으므로 밖으로 보낼 때는 공유용을 쓰고 읽어 본 뒤 보냄 |
| Defensive SIEM 개요 | 저장한 OpenSearch 연결의 감사 로그·탐지 결과를 기간별로 집계. 이어진 탐지를 사건으로 묶고, 출발지별 위험도와 이상 징후(요청·5xx 급증, 로그인 공격, 경로 탐색, 공격 도구 등)를 보여 주며, 실제 요청까지 좁혀 가는 상세 추적, 분류와 처리 기록, 기간 보고서, 알림을 제공. OpenSearch에는 쓰지 않음 | 이상 징후는 탐지 규칙이 아닌 통계·패턴 신호. 필드가 없는 검사는 건너뛰고, 여러 인덱스를 합친 값은 근사치 |
| Defensive 자율헌팅 | 취약점·공격 기법과 허용한 로그 조회 범위에서 리서치·설계·조사·판정 | 단계별 근거 참조와 자료 부족 사유를 검토 |
| 로그 연결 | Splunk·OpenSearch를 로그 근거의 출처로 등록하고 스트림별 인덱스와 필드를 지정 | **연결 테스트**와 **스트림 확인**이 모두 성공하는지 확인 |
| Closed-loop 평가 | 기준 실행과 개선 후 재실행의 로그·규칙 결과 비교 | 후보 규칙의 일치와 실제 SIEM 경보를 구분 |

취약점 상세의 방어 검증·침해 조사는 로그 연결 없이 파일 업로드로 시작할 수 있습니다. **자율헌팅은 로그 연결(Splunk 또는 OpenSearch)과 LLM 설정이 필요합니다.** 연결의 인덱스와 로그 유형(Splunk는 `sourcetype`)은 조사 범위에 맞게 설정합니다. 시나리오 생성, ARTEX 진단, AI 조사와 자율헌팅은 설정한 모델을 호출하므로 비용과 실행 한도가 발생할 수 있습니다.

## 빠른 시작

**Docker**(Docker Desktop 또는 Docker Engine과 Compose v2)와 **git**이 있으면 됩니다. Docker에 메모리 6 GB 이상(OpenSearch까지 켜면 8 GB 이상)을 주는 것을 권합니다.

내 PC에서 혼자 쓸 때:

```sh
git clone https://github.com/ywjung/artex-ko-plus.git
cd artex-ko-plus
./install.sh --local
```

서버에 두고 팀이 함께 쓸 때(Linux 서버의 터미널에서 한 줄. `--allow`에는 접속할 PC의 주소):

```sh
curl -fsSL https://raw.githubusercontent.com/ywjung/artex-ko-plus/main/install.sh | bash -s -- --server --allow 10.20.30.15
```

`install.sh`는 메모리·디스크·포트를 먼저 확인하고, 받은 소스와 같은 커밋으로 [미리 만들어 둔 이미지](https://github.com/ywjung/artex-ko-plus/pkgs/container/artex-ko-plus)를 받아 띄웁니다(Intel·AMD와 ARM). 그 이미지가 아직 없거나 소스를 고쳤으면 그 자리에서 빌드합니다. 옵션 없이 실행하면 설치 방식을 물어봅니다.

| 하려는 일 | 볼 문서 |
|---|---|
| 첫 진단까지 그림을 보며 따라 하기 | [처음 시작하기](docs/GETTING_STARTED_KO.md) |
| 나온 결과를 읽고 무엇부터 할지 정하기 | [결과 읽고 분석하기](docs/READING_RESULTS_KO.md) |
| 서버 설치, 오프라인 설치, 옮기기, 문제 해결 | [설치와 서버 운영](docs/INSTALL_GUIDE_KO.md) |

설치한 뒤에는 [http://localhost:8787/](http://localhost:8787/)에서 관리자 계정(`ARTEX`)의 비밀번호를 정하고, **시스템 → LLM**에 모델 연결을 등록해 활성으로 설정합니다.

![통합 현황 화면: 왼쪽 메뉴의 세 영역과 단계별 다음 할 일](docs/guide-images/start-dashboard.jpg)

기본 구성은 **AegisLoop 앱, PostgreSQL, 그리고 바로 시험해 볼 실습 대상(Juice Shop과 감사 프록시)**입니다. 원격 접속과 OpenSearch는 필요할 때 켭니다. 로컬 DB 비밀번호와 로그인 서명 키는 실행 스크립트가 만들어 `.env.local`과 `.local-runtime/`에 두며 배포 소스에 포함되지 않습니다.

| 포트 | 열리는 범위 | 용도 |
|---|---|---|
| `8787` | 앱이 실행되는 기기(`127.0.0.1`) | 화면과 API |
| `8788` | 앱이 실행되는 기기(`127.0.0.1`) | 요청을 기록하는 프록시 |
| `8789` | 앱이 실행되는 기기(`127.0.0.1`) | 원격 접속 포워더가 앱에 접속을 넘기는 곳. 직접 쓰지 않습니다 |
| `8790` | 다른 기기(포워더를 켰을 때만) | 원격 접속(HTTPS). 허용 목록에 등록한 주소만 통과 |
| `3000`, `8791` | 앱이 실행되는 기기(`127.0.0.1`) | 실습 대상 Juice Shop(감사 프록시를 거쳐 열림) |
| `9201`, `5602` | 앱이 실행되는 기기(OpenSearch를 켰을 때만) | OpenSearch API, OpenSearch Dashboards |

처음 설치할 때 이 포트를 다른 프로그램이 쓰고 있으면 빈 포트로 바꿔 띄우고, 바꾼 값을 `.env.local`에 적습니다. 직접 바꾸려면 `.env.local`에 한 줄로 적고(예: `ARTEX_PRACTICE_PORT=3001`) `./scripts/local-start.sh`를 다시 실행합니다. 상태 확인, 업데이트, 백업, OpenSearch 스크립트도 모두 이 파일의 값을 따릅니다. 바꿀 수 있는 값과 기본값은 [`.env.example`](.env.example)에 있습니다(읽어 보는 목록이므로 그대로 `.env.local`로 복사하지 마세요).

```sh
# 이 기기가 설치할 준비가 됐는지만 확인(바꾸는 것 없음)
./scripts/preflight.sh

# 다시 실행(고친 소스가 있으면 빌드해서 반영)
./scripts/local-start.sh

# 스택의 컨테이너를 모두 멈추고 저장된 데이터는 유지
./scripts/local-stop.sh

# 버전, 컨테이너, 원격 접속, 마지막 백업, 디스크를 한 번에 확인
./scripts/local-status.sh

# 에이전트의 브라우저 도구·자주 쓰는 프로그램이 제대로 갖춰졌는지 확인(설치 직후·다른 서버에 올린 뒤)
./scripts/verify-agent.sh

# 백업한 뒤, 검사를 통과한 새 버전으로 올리기
./scripts/local-update.sh

# 별도 임시 DB와 모의 모델·Splunk를 이용한 통합 테스트
./scripts/local-test.sh
```

프로그램에 알려진 취약점(CVE)이 있는지 점검하고, 고칠 때마다 줄어드는 과정을 작업의 **CVE 개선** 탭에 쌓을 수 있습니다. 자세한 순서는 [CVE 점검과 개선 과정 보기](docs/CVE_CHECK_KO.md)에 있습니다.

```sh
# 낡은 라이브러리를 쓴 실습 프로그램을 네 단계로 고치며 0건까지(1은 작업 번호)
./scripts/cve-check.sh --task 1 --practice

# 내 프로그램: 이미지나 소스 폴더. 고친 뒤 다시 돌리면 이어서 비교합니다
./scripts/cve-check.sh --task 1 --image myapp:1.1 --note 'lodash를 4.18.1로 올림'
```

올리기(push) 전에는 CI와 같은 검사를 한 번에 돌려 볼 수 있습니다.

```sh
# Go·화면·저장소 검사를 모두. 보통 2분 안팎
./scripts/pre-push-check.sh

# 고른 것만: go, web, repo
./scripts/pre-push-check.sh web
```

검사마다 통과·실패를 한 줄로 알리고, 실패한 것은 기록 끝부분을 함께 보입니다. DB 시험은 빈 PostgreSQL을 임시 포트에 띄웠다가 지우므로 앱의 데이터베이스와 `.env.local`은 건드리지 않습니다. Docker와 Go, Node.js, Python 3이 필요하고, 처음 한 번은 `cd web && npm ci`를 해 둡니다. 스택을 처음부터 띄우는 통합 시험과 알려진 취약점 조회는 돌리지 않습니다.

| CI 워크플로 | 도는 때 | 하는 일 |
|---|---|---|
| `ci.yml` | `main`에 푸시할 때와 모든 PR | Go 시험, 화면 검사와 화면 시험, 문서 링크·스크립트·compose·실습 규칙 검사, Go·npm의 알려진 취약점 조회 |
| `publish-image.yml` | `main`에서 `ci.yml`을 통과한 커밋마다, 매주 월요일 09:20(그날 못 했으면 다음 날) | 앱 이미지를 만들어 새 기기에 설치해 보고, 스택 시험까지 통과했으면 공개 저장소의 `latest`로 삼음. 월요일에는 새 커밋이 없어도 OS 패키지(에이전트가 쓰는 Chromium 등)의 보안 수정을 받아 다시 만듦 |
| `stack.yml` | 스택, 설치 스크립트, SIEM에 관련된 파일이 바뀔 때 | 스택을 처음부터 띄워 로그 수집, 탐지, 알림, 차단, 백업·복원까지 확인 |
| `detections.yml` | `detections/`나 탐지 규칙이 근거로 삼는 소스 파일이 바뀔 때 | 탐지 규칙과 로그 분류 스크립트 검사 |
| `image-scan.yml` | 매주 월요일 06:30, 컨테이너 구성이 바뀔 때 | 앱이 쓰는 컨테이너 이미지의 알려진 취약점 점검(직접 만드는 이미지에 고칠 수 있는 높음·심각 항목이 있으면 실패, 받아 쓰는 이미지는 결과만 남김)과 `Dockerfile.local`에 고정한 npm보다 새 버전이 나왔는지 확인 |

의존성과 이미지의 새 버전은 Dependabot이 매주 월요일에 확인해 PR로 올립니다(Go, npm, pip, GitHub Actions, Dockerfile의 기반 이미지, compose가 받아 쓰는 이미지). 실습 대상 이미지와, 데이터 볼륨을 쓰는 이미지(PostgreSQL, OpenSearch 등)의 큰 버전은 손으로 올립니다. 포크에서는 저장소 설정에서 Dependabot version updates를 켜야 동작합니다.

`ci.yml`은 빈 PostgreSQL을 띄워, DB를 쓰는 시험까지 포함해 Go 시험 전체(`go test -race ./...`)를 돌립니다. `-race`는 고루틴끼리 같은 값을 잠그지 않고 읽고 쓰면 시험을 실패시킵니다. 로컬에서 같은 범위를 돌리려면 버려도 되는 빈 데이터베이스를 `ARTEX_PG_DSN`으로 지정합니다. 시험이 데이터를 만들고 지우므로 앱이 쓰는 데이터베이스를 가리키면 안 됩니다. 지정하지 않으면 DB를 쓰는 시험은 건너뜁니다. 같은 데이터베이스로 여러 번 돌려도 됩니다. 시험은 자기가 만든 행을 지우고, 정해진 이름을 쓰는 시험은 예전 실행이 남긴 같은 이름의 행을 먼저 지웁니다. 다만 고유한 이름으로 만드는 행(작업·발견 사항 등)은 남을 수 있어, 오래 쓴 시험용 데이터베이스는 가끔 새로 만드는 편이 깔끔합니다.

CI는 화면 시험도 돌립니다. `web/e2e/`의 Playwright 시험은 정적 빌드를 띄우고 API 요청에는 시험이 직접 답하므로(가짜 API) 백엔드·DB·OpenSearch 없이 돕니다. 지금은 SIEM 개요(자동 새로고침, 사건과 공격 연쇄, 탐지 분류, 출발지별 위험도, 이상 징후와 무시, 실습 프록시 차단, 기간·자동 보고서, 소급 탐지, 상세 추적과 내보내기), 작업의 CVE 개선 탭(회차가 0건까지 줄어드는 모습, 결과 파일 넣기·지우기), 보고서 탭(취약점을 펼쳐 읽기, 시험 범위, 내려받은 파일과 공유용), 취약점 목록과 상세(재현 여부·CWE·조치 기한으로 거르고 고치기, 위험 수용, 변경 이력, 중복 정리, 재검증, 두 테마에서 키보드로 닿은 상태 선택 상자의 초점 표시와 열린 상태 목록에서 키보드가 가리키는 항목의 표시), 방어 검증(로그 자동 조회, 재검증 주기), 조치 기한 설정과 알림 채널(두 테마에서 실패·적체 표시의 대비 포함), 로그인(유의사항 동의, 틀린 비밀번호와 잠금 안내, 만료된 로그인), 작업 목록(찾기, 일시정지·재개, 만들기, 삭제, 두 테마에서 체크한 행의 취약점 수·작업 개요 경고 아이콘·마우스를 올린 삭제 버튼의 대비, 키보드로 닿은 검색창·외곽선 버튼·삭제 버튼·탭 아래 목록의 초점 표시 대비, 계정 메뉴·검색 목록·LLM 설정 목록에서 키보드가 가리키는 항목의 표시, 오른쪽 위 계정 메뉴를 키보드로 열기와 그 초점 표시, 아바타의 머리글자, 색 프리셋 세 가지에서의 초점 표시와 사이드바 아이콘), 시험 계정(넣기·고치기·지우기), LLM 설정(활성 설정 바꾸기, 연결 테스트와 저장, 장애 전환, 카드 안 버튼의 키보드 동작), 탐색 경로 그래프(전체 보기, 테마 색, 두 테마에서 카드 아래 작은 글자의 대비, 카드 상세, 옮긴 카드 유지), 도구 실행 목록(두 테마에서 성공·실패 표시의 대비), LLM 기록(삭제 확인 버튼이 다른 삭제 버튼과 같은 빨간 버튼인지), 대화("@"로 여는 목록에서 키보드가 가리키는 항목의 표시), 도움말(첫 화면의 사용 흐름 단계와 하려는 일에서 해당 절과 그림 열기, 가이드 사이 링크), 통합 현황의 다음 할 일과 재진단 비교, 진단 현황의 취약점 수, 에이전트 설정(한 부분을 저장해도 다른 부분에 쓰던 내용 유지), 서버 오류·연결 실패 알림(불러오지 못한 설정은 저장하지 못하게 막기), 좁은 화면(노트북·휴대폰 너비에서 내용이 잘리지 않는지), 쓰기 편한지(탭 제목, 마우스로 여는 것을 키보드로도 열기, 본문으로 건너뛰기, 잘린 글의 전체 보기, 화면이 깨졌을 때의 안내), 글자 대비(기본 색과 색 프리셋 세 가지의 두 테마에서 SIEM 개요·작업 목록과 계정 메뉴·열어 둔 검색창·취약점 목록과 상세·도구 실행 목록과 상세·대화·진단 현황·탐색 경로 그래프·CVE 개선 탭의 차트·트래픽 상세·자산 동기화 화면의 모든 글자와 입력란의 안내 문구, 꺼 둔 가로채기·자산 차단 규칙, 순환에서 뺀 LLM 설정, 메뉴의 승인 대기 수)를 확인합니다. 화면이 부르는 API가 늘면 시험이 알려 주도록, 시험이 답하지 않은 요청은 실패로 셉니다. 라벨이 빠져 키 이름이 그대로 보이는 화면, 이름 없는 버튼·입력란이 있거나 큰 제목과 본문 영역이 하나씩이 아닌 화면도 실패로 셉니다.

```sh
cd web
npm run build:static
npx playwright install chromium   # 처음 한 번
npm run test:e2e
# 설치된 Google Chrome으로 돌리려면
PLAYWRIGHT_CHANNEL=chrome npm run test:e2e
```

화면 상단의 **버전**은 빌드한 소스의 커밋 날짜와 커밋 ID입니다(예: `20261220-381644b`). 커밋하지 않은 변경이 있으면 끝에 `-dirty`가 붙습니다. 서버에 어느 소스가 올라가 있는지 확인할 때 씁니다.

루트의 `docker-compose.yml`은 내려간 상류 이미지(autumn27/artex)를 받는 기반 프로젝트 경로라 이 확장에서는 쓰지 않습니다. `install.sh`와 `./scripts/local-start.sh`는 `docker-compose.local.yml`을 쓰고, 앱 이미지는 `ghcr.io/ywjung/artex-ko-plus`에서 지금 커밋의 것을 받거나 소스에서 빌드합니다.

### 다른 기기에 같은 구성 만들기

저장소에는 소스와 스크립트만 있습니다. 비밀값, 설정, 쌓인 데이터는 기기마다 따로 만들어지며 저장소에 올라가지 않습니다. 그래서 어떻게 옮길지에 따라 방법이 다릅니다. 순서와 그림은 [설치와 서버 운영](docs/INSTALL_GUIDE_KO.md)에 있습니다.

| 경우 | 방법 |
|---|---|
| 구성만 같게, 데이터는 새로 | 새 기기에서 `./install.sh --server --opensearch`. 관리자 비밀번호, **시스템 → LLM**, 접속할 PC만 새로 정합니다. OpenSearch의 로그 연결은 자동으로 등록됩니다 |
| 설정과 데이터까지 그대로 | 쓰던 기기에서 `./scripts/local-backup.sh --with-opensearch`, 백업 폴더를 옮긴 뒤 새 기기에서 `./install.sh --restore <백업 폴더>` |
| 새 기기에 인터넷이 없음 | 인터넷이 되는 기기에서 `./scripts/make-offline-bundle.sh`로 소스와 이미지를 파일 하나로 묶어 옮깁니다. 서버에서는 내려받기도 빌드도 하지 않습니다 |

백업에는 비밀값이 들어 있으니 안전한 경로로 옮기세요. 옮긴 뒤 구성이 맞는지는 `./scripts/local-status.sh`로, 에이전트의 브라우저 도구와 자주 쓰는 프로그램이 제대로 뜨는지는 `./scripts/verify-agent.sh`로 확인합니다.

### 서버에 설치해 팀이 함께 쓰기

기본 주소(`http://127.0.0.1:8787/`)는 앱이 실행되는 기기에서만 열립니다. 다른 PC는 원격 접속 포워더의 HTTPS 주소로 들어오고, 허용 목록에 등록한 주소만 통과합니다. `./install.sh --server --allow <PC 주소>`로 설치했으면 아래 1·2번은 끝나 있습니다. 서버에는 Docker 외에 `openssl`과 `python3`가 있어야 합니다.

1. 서버에서 포워더를 켭니다. 앱과 같은 `artex-local` 스택의 컨테이너로 뜨고, 한 번 켜 두면 서버를 다시 켜거나 `local-start.sh`로 스택을 다시 띄울 때 함께 올라옵니다.

   ```sh
   ./scripts/remote-access-start.sh
   ```

2. 서버의 기본 주소로 들어가 **시스템 → 접속 허용 IP**에서 접속할 PC의 주소를 등록합니다. 목록에 없는 주소에는 화면도 API도 내주지 않습니다. 서버의 셸에서 `./scripts/remote-access-allow.sh <PC 주소>`로 등록해도 됩니다. 화면이 없는 서버라면 내 PC에서 `ssh -L 8787:127.0.0.1:8787 <계정>@<서버 주소>`로 연결해 둔 채 내 PC의 브라우저에서 `http://127.0.0.1:8787/`을 엽니다. 처음 설치한 뒤의 관리자 비밀번호 설정(`/setup/`)도 같은 방법으로 합니다.
3. 등록한 PC에서 `https://<서버 주소>:8790/`으로 접속합니다. 인증서는 서버에서 직접 만든 것이라 브라우저가 처음 한 번 경고합니다. 포워더가 출력한 지문과 같은지 확인하고 계속합니다.

| 하려는 일 | 방법 |
|---|---|
| 서버 이름이나 고정 주소를 인증서에 넣기 | `ARTEX_REMOTE_HOSTNAMES=aegis.corp.example ./scripts/remote-access-start.sh`. 인증서가 이미 있으면 `ARTEX_REMOTE_RENEW_CERT=1`을 함께 줍니다 |
| 사내 인증 기관에서 받은 인증서 쓰기 | `.local-runtime/remote-access-tls/`에 `cert.pem`과 `key.pem`으로 둡니다 |
| 접속 포트 바꾸기 | `ARTEX_REMOTE_PORT=9443 ./scripts/remote-access-start.sh` |
| 포워더 끄기 | `./scripts/remote-access-stop.sh`. 허용 목록과 인증서는 남습니다 |
| 서버의 셸에서 허용 목록 고치기 | `./scripts/remote-access-allow.sh 10.20.30.15 --note '보안팀 분석 PC'`. `--hours 8`은 기한, `--remove <주소>`는 삭제, `--list`는 조회입니다 |
| 잊은 비밀번호 다시 정하기 | `./scripts/local-reset-password.sh`. 모든 기기의 로그인이 끊기고 로그인 잠금도 풀립니다 |

- **PC별 허용은 Linux 서버의 Docker Engine에서 동작합니다.** Docker Desktop(macOS·Windows)과 rootless Docker는 컨테이너에 실제 접속 주소를 넘기지 않아 모든 원격 접속이 내부 주소 하나로 보입니다. 그런 기기에서 PC별로 막으려면 `ARTEX_REMOTE_MODE=host ./scripts/remote-access-start.sh`로 포워더를 호스트에서 실행합니다.
- 서버의 방화벽에서는 접속 포트(기본 `8790`)만 엽니다.
- 화면의 **거부·로그인 잠금 알림**을 켜 두면 목록에 없는 주소의 접속 시도와 로그인 잠금을 **시스템 → 알림 발송**의 채널로 알립니다. **시험 알림 보내기**로 실제로 도착하는지 확인할 수 있습니다.
- 허용할 때 **기한**(1시간~30일)을 고르면 그 시간이 지난 뒤 목록에서 저절로 지워집니다. 외부 인력이나 임시 PC를 잠깐 열어 줄 때 씁니다.
- 허용 목록에서 **모든 기기 통과**로 표시된 항목은 Docker 내부 주소를 허용한 것입니다. 접속 주소가 가려지는 환경에서는 그 항목 하나로 모든 기기가 통과하므로, PC별로 막아야 하면 지우세요.
- 계정은 하나(`ARTEX`)를 함께 씁니다. 로그인을 연속으로 틀리면 그 주소의 로그인을 잠시 막습니다. 비밀번호를 바꾸면 다른 기기의 로그인이 모두 끊기며, 사용자 메뉴의 **모든 기기에서 로그아웃**으로도 끊을 수 있습니다.
- 로그인과 설정·데이터를 바꾼 요청은 접속 주소와 함께 **시스템 → 접속 기록**에 남습니다. 계정을 함께 쓰므로 누가 한 일인지는 접속 주소로 가려냅니다.

자세한 내용은 [화면 안내의 접속 허용 IP](docs/SCREEN_GUIDE_KO.md#접속-허용-ip)를 보세요.

### 백업과 복원

데이터는 DB(Docker 볼륨), `data/`, 비밀값(`.env.local`, `.local-runtime/`)에 나뉘어 있습니다. 아래 스크립트가 한 폴더에 모아 줍니다.

```sh
# 앱을 띄운 채로 backups/aegisloop-<날짜-시각>/ 에 백업
./scripts/local-backup.sh

# 다른 폴더 아래에 백업 (예: NAS)
./scripts/local-backup.sh /mnt/nas/aegisloop

# 백업한 뒤 최근 14개만 남기고 오래된 것을 지움
./scripts/local-backup.sh --keep 14

# OpenSearch 데이터도 함께 백업 (그동안 OpenSearch 가 1분쯤 멈춤)
./scripts/local-backup.sh --with-opensearch

# 무엇을 할지 확인한 뒤 되돌리기
./scripts/local-restore.sh backups/aegisloop-20261220-103000
./scripts/local-restore.sh backups/aegisloop-20261220-103000 --yes
```

- 백업에는 DB, `data/`, 비밀값, 그리고 감사 로그(`evidence-local/`)가 들어갑니다. OpenSearch에 쌓인 로그·탐지 규칙·대시보드는 `--with-opensearch`를 줄 때만 들어갑니다. cron에서는 `ARTEX_BACKUP_OPENSEARCH=1`로도 켤 수 있습니다.
- 쓰던 설치에 되돌릴 때는 DB, `data/`, 감사 로그, 백업에 있으면 OpenSearch 데이터와 그 비밀번호를 되돌립니다. DB 비밀번호와 원격 접속 인증서·설정은 지금 것을 그대로 쓰고, 로그인 서명 키는 백업과 다를 때만 바꿉니다. 키가 바뀌면 모든 기기의 로그인이 끊깁니다.
- 백업 폴더에는 DB 비밀번호와 로그인 서명 키가 들어 있습니다. 접근 권한을 제한하고, 서버 밖으로 옮길 때는 암호화하세요. 로그인 서명 키는 저장해 둔 로그 연결의 인증 정보와 시험 계정의 비밀번호를 푸는 데도 쓰므로 DB와 함께 보관해야 합니다.
- 되돌리기 전에 지금 상태를 `backups/before-restore/`에 먼저 백업하고(백업에 OpenSearch 데이터가 있으면 지금의 OpenSearch 데이터도 함께), 지금의 `data/`와 `evidence-local/`은 지우지 않고 이름 뒤에 `.before-restore-<시각>`을 붙여 옮겨 둡니다. 되돌리는 동안 앱이 멈춥니다.
- **새 서버로 옮길 때**는 소스를 받은 뒤 `./install.sh --restore <백업 폴더>`를 실행합니다. 백업의 비밀값과 원격 접속 설정까지 그대로 옮기고, 직접 만든 접속 인증서는 새 서버의 주소로 다시 만듭니다. 백업에 OpenSearch 데이터가 없으면 OpenSearch는 꺼진 채로 뜨므로, 필요하면 `./scripts/opensearch-start.sh`로 켭니다.
- `--keep`을 주지 않으면 오래된 백업을 지우지 않습니다.
- **날마다 자동으로 받으려면** `./scripts/local-backup-schedule.sh`를 한 번 실행합니다. 날마다 03:30에 받고 최근 14개만 남깁니다(macOS는 launchd, Linux는 crontab에 등록). `--time 01:00 --keep 30`으로 바꾸고, `--with-opensearch`로 OpenSearch 데이터도 담고, `--status`로 확인하고, `--remove`로 지웁니다. 기록은 `backups/backup.log`에 쌓입니다. 백업할 시각에 기기가 꺼져 있거나 Docker가 돌고 있지 않으면 그날은 건너뜁니다. macOS는 그 시각에 잠들어 있었다면 깨어난 뒤에 한 번 실행합니다. 마지막 백업이 7일보다 오래되면 `./scripts/local-status.sh`가 알립니다. 백업을 다른 디스크나 서버로 옮기는 일은 하지 않으므로 따로 챙기세요.
- `./scripts/local-update.sh`는 자동 검사와 새 기기 설치를 모두 통과한 마지막 버전까지만 받습니다. 그 뒤에 올라온 커밋이 있으면 몇 개인지 알려 주고, 통과한 다음에 받습니다. 통과했는지 확인할 수 없으면(`ghcr.io`에 닿지 못할 때) 아무것도 바꾸지 않고 멈춥니다. 검사와 관계없이 모두 받으려면 `--unverified`를 줍니다.
- 새 커밋이 없어도 공개 이미지가 새로 나왔으면 받습니다. 에이전트가 쓰는 Chromium 같은 OS 패키지는 보안 수정이 잦아서, 매주 월요일에 같은 버전의 이미지를 다시 만들어 시험한 뒤 올립니다.
- 새 소스를 받기 전에 백업부터 합니다. 방금 백업했으면 `--no-backup`으로 건너뛰고, 새 커밋이 없어도 OS 패키지를 새로 받아 소스에서 다시 빌드하려면 `--rebuild`를 줍니다. 직접 고친 파일 때문에 새 소스를 그대로 받을 수 없으면 아무것도 바꾸지 않고 멈춥니다. 올린 뒤 문제가 생기면 스크립트가 알려 주는 명령으로 예전 커밋에 돌아갑니다.
- 진행 중인 작업이 있으면 그 작업의 파일과 DB가 조금 어긋날 수 있습니다. 조용한 시간에 받으세요.

### 실습 환경

설치하자마자 진단과 방어 검증을 해 볼 수 있도록, 실습 대상이 앱과 같은 스택(`artex-local`)으로 함께 뜹니다. 따로 실행할 것이 없습니다.

| 서비스 | 하는 일 | 주소 |
|---|---|---|
| `test-juice-shop` | 실습 대상 OWASP Juice Shop(일부러 취약하게 만든 앱) | 브라우저에서 `http://localhost:3000/`(감사 프록시를 거쳐 열립니다) |
| `test-observer` | 실습 대상 앞의 감사 프록시. 요청을 `evidence-local/juice-shop-defense/logs`에 기록해 방어 검증의 로그 근거로 씁니다 | 앱에서 `http://juice-shop:3000`, 브라우저에서 `http://localhost:8791/` |

- 앱에서 대상 주소로 `http://juice-shop:3000`을 넣으면 요청이 감사 프록시를 거쳐 Juice Shop으로 갑니다.
- 둘 다 서버가 있는 기기(`127.0.0.1`)에만 열립니다. 다른 기기에서는 접속할 수 없습니다.
- 쓰지 않으려면 `.env.local`에 `ARTEX_PRACTICE=0`을 넣고 `./scripts/local-start.sh`를 다시 실행합니다.
- 처음 시작할 때 실습 대상 이미지를 약 0.5 GB 받습니다. 감사 프록시는 앱 이미지를 그대로 씁니다.
- `/ftp` 목록 화면은 Juice Shop이 응답 길이를 실제보다 크게 알려 주는 탓에 끝이 잘린 응답으로 옵니다(브라우저에는 그대로 보입니다). 감사 기록에는 `action: unknown`과 함께 사유 `transport_error: upstream_short_body`, 알린 길이와 실제로 온 길이가 남습니다. 방어 검증에는 `/ftp/legal.md` 같은 파일 경로를 쓰세요.
- 감사 프록시의 기록 파일은 32 MiB(상태 기록은 8 MiB)가 차면 `<이름>.1`로 넘기고 새 파일을 씁니다. 종류마다 최근 두 개만 남으므로 디스크를 끝없이 쓰지 않습니다.

로그 시스템은 필요할 때 켭니다. 한 번 켜 두면 그 뒤로는 `./scripts/local-start.sh`가 스택과 함께 띄웁니다.

| 스크립트 | 하는 일 |
|---|---|
| `./scripts/opensearch-start.sh` | OpenSearch, 로그 수집기, OpenSearch Dashboards(`http://127.0.0.1:5602`)를 같은 스택에 띄우고 샘플 로그와 탐지 규칙, 보존 정책(90일 뒤 삭제), 앱의 로그 연결까지 준비합니다. 처음 한 번 받는 이미지가 합쳐 약 4.6 GB입니다 |
| `./scripts/opensearch-stop.sh` | 위 세 가지를 끕니다. 데이터는 남습니다. `--delete-data`를 주면 데이터와 비밀번호, 인증서까지 지웁니다 |

OpenSearch의 인증서와 계정 비밀번호는 처음 켤 때 이 기기에서 만듭니다. 이미지에 든 데모 인증서와 데모 계정은 쓰지 않습니다. 예전 버전에서 데모 인증서로 쓰던 설치는 `./scripts/opensearch-start.sh`를 한 번 실행하면 바뀌며, 그 뒤 로그 연결의 인증서 지문을 새 값으로 고쳐야 합니다([자세히](docs/OPENSEARCH_PRACTICE_KO.md#주의)).

VulnBank와 Splunk 같은 다른 실습 대상은 기본 구성에 들어 있지 않습니다.

구성 값과 연결 등록 방법은 [OpenSearch 로그 연결 실습](docs/OPENSEARCH_PRACTICE_KO.md)에 있습니다.

## 시스템 아키텍처

Next.js 화면은 Go 서버에서 제공하며, 작업·취약점·방어 계획·조사 이력은 PostgreSQL에 저장합니다. ARTEX Planner·Worker는 허가된 작업 범위에서 진단을 수행합니다. Defensive는 저장된 취약점 근거와 실행 로그를 연결하고, 파일 또는 읽기 전용 Splunk·OpenSearch 조회로 조사 근거를 준비합니다. 다른 PC의 접속은 원격 접속 포워더가 HTTPS로 받아 접속 주소와 함께 서버에 넘기고, 서버가 허용 목록으로 걸러 냅니다.

```mermaid
flowchart LR
    UI["Next.js 웹 화면"] --> API["Go 서버"]
    PC["다른 PC의 브라우저"] --> FWD["원격 접속 포워더<br/>HTTPS · 8790"]
    FWD -- "허용 목록 확인" --> API
    API --> DB[(PostgreSQL)]
    API --> AG["ARTEX Planner · Worker"]
    AG --> TARGET["허가된 진단 대상"]
    API --> LOG["로그 파일 · Splunk·OpenSearch 조회"]
    API --> LLM["사용자가 설정한 LLM"]
```

### 컨테이너 구성

`./scripts/local-start.sh`로 띄우면 모든 컨테이너가 compose 프로젝트 `artex-local` 하나로 뜹니다. 컨테이너 이름은 `artex-local-<서비스>-1`입니다. 이름이 `test-`로 시작하는 것은 시험 대상이고, 나머지는 실제로 쓰는 구성 요소입니다.

```mermaid
flowchart LR
    PC["다른 PC"] --> RA["remote-access<br/>:8790"]
    RA --> APP["artex<br/>:8787"]
    APP --> PG[("postgres")]
    APP -- "진단 요청" --> OBS["test-observer<br/>:3000 · :8791"]
    OBS --> JS["test-juice-shop<br/>(격리된 네트워크)"]
    OBS -- "요청 기록 파일" --> SHIP["log-shipper"]
    SHIP --> OS[("opensearch<br/>:9201")]
    APP -- "로그·경보 조회" --> OS
    DASH["dashboards<br/>:5602"] --> OS
```

| 서비스 | 용도 | 뜨는 조건 | 호스트에 여는 주소 | 데이터가 남는 곳 |
|---|---|---|---|---|
| `artex` | 앱 본체입니다. 웹 화면과 API를 제공하고, 에이전트가 진단·방어 검증·조사를 실행합니다 | 항상 | `127.0.0.1:8787`(화면·API), `8788`(요청을 기록하는 프록시), `8789`(원격 접속 리스너) | `data/`, `skills/` 폴더 |
| `postgres` | 앱의 DB입니다. 작업, 취약점, 방어 계획, 조사 이력, 설정, 접속 기록을 저장합니다 | 항상 | 열지 않음(스택 안에서만) | 볼륨 `pgdata` |
| `remote-access` | 원격 접속 포워더입니다. 다른 기기의 접속을 HTTPS로 받아 `artex`의 원격 접속 리스너로 넘깁니다. 허용 목록 확인은 `artex`가 합니다 | `remote-access-start.sh`로 켠 뒤 | `0.0.0.0:8790` | 인증서(`.local-runtime/remote-access-tls/`) |
| `opensearch` | 로그를 저장하고 검색하며, Security Analytics로 탐지 규칙을 돌립니다. 앱의 「로그 연결 → OpenSearch」가 조회하는 곳입니다 | `opensearch-start.sh`로 켠 뒤 | `127.0.0.1:9201` | 볼륨 `practice-os-data` |
| `log-shipper` | 로그 수집기(Fluent Bit)입니다. 감사 프록시가 남긴 요청 기록 파일을 읽어 `opensearch`로 보냅니다 | `opensearch`와 함께 | 열지 않음 | 볼륨 `practice-os-shipper-state`(어디까지 보냈는지) |
| `dashboards` | OpenSearch Dashboards입니다. 로그와 탐지 결과를 화면으로 봅니다 | `opensearch`와 함께 | `127.0.0.1:5602` | 없음(설정은 `opensearch`에 저장) |
| `test-juice-shop` | 시험 대상인 OWASP Juice Shop입니다. 일부러 취약하게 만든 앱이며 운영 서비스가 아닙니다. 다른 컨테이너에 닿지 못하게 별도 네트워크에 둡니다 | 항상(`ARTEX_PRACTICE=0`이면 뜨지 않음) | 열지 않음(감사 프록시를 거쳐서만) | 없음(다시 뜨면 초기 상태) |
| `test-observer` | 시험 대상 앞의 감사 프록시입니다. 앱이 부르는 `http://juice-shop:3000`을 받아 요청을 기록한 뒤 `test-juice-shop`으로 넘깁니다. SIEM 개요에서 막기로 승인한 출발지는 넘기지 않고 `403`으로 돌려보냅니다. 이 기록이 방어 검증의 로그 근거입니다 | `test-juice-shop`과 함께 | `127.0.0.1:3000`, `8791`(둘 다 같은 곳) | `evidence-local/juice-shop-defense/logs/` |

- `remote-access`만 다른 기기에서 닿습니다. 나머지는 서버가 있는 기기(`127.0.0.1`)에만 열리거나 아예 열리지 않습니다.
- 네트워크는 둘입니다. 시험 대상 `test-juice-shop`은 밖으로 나가는 길이 없는 `test-target` 네트워크에만 있어서 앱·DB·OpenSearch에도, 인터넷에도 닿지 못합니다. 감사 프록시 `test-observer`만 두 네트워크에 걸쳐 있고, 호스트에서 시험 대상을 여는 두 포트도 이 프록시가 받습니다.
- `artex`는 메모리를 4 GB, `postgres`는 1 GB까지 씁니다. 동시에 돌리는 작업이 많아 작업이 메모리 부족으로 끊기면 `.env.local`에 `ARTEX_MEM_LIMIT=8g`처럼 적고 `local-start.sh`를 다시 실행합니다(DB는 `ARTEX_DB_MEM_LIMIT`).
- 컨테이너끼리는 서비스 이름으로 부릅니다. 예외가 둘 있습니다. `juice-shop`은 `test-observer`를, `juice-shop-origin`은 `test-juice-shop`을 가리킵니다. 그리고 `opensearch`는 예전 이름인 `practice-opensearch`로도 닿습니다(저장해 둔 로그 연결이 이 이름을 씁니다).
- **에이전트가 시킨 명령은 앱과 다른 사용자로 돕니다.** 에이전트는 시험 대상이 보낸 내용을 읽고 움직이므로, 대상이 심어 둔 글에 속아 엉뚱한 명령을 실행할 수 있습니다. 그래서 셸 명령, 파일 도구, 사용자 정의 도구, 명령으로 실행하는 MCP 서버를 `artex` 컨테이너 안의 별도 사용자 `agent`로 실행합니다. 이 사용자는 DB 접속 정보, 환경 변수로 넣은 LLM 키, 로그인 서명 키를 읽지 못하고 앱의 파일을 고치지 못합니다. `nmap -sS`처럼 원시 소켓을 쓰는 스캔은 그대로 됩니다.
  - 에이전트는 작업 폴더와 자기 홈 폴더에만 씁니다. `pip install`은 되지만 `apt install`처럼 시스템에 설치하는 명령은 실패합니다. 필요한 도구는 `Dockerfile.local`에 넣고 이미지를 다시 만드세요.
  - macOS와 Windows의 Docker Desktop은 호스트와 공유하는 폴더에서 사용자별 권한을 지켜 주지 않습니다. 그래서 에이전트가 `data/`와 `skills/` 폴더의 다른 파일을 읽거나 고치는 것까지는 막지 못합니다. 비밀값은 이 두 폴더에 두지 않습니다.
  - Docker 없이 실행하면 사용자를 나누지 않고, 환경 변수의 비밀값만 명령에 넘기지 않습니다. 지금 어느 쪽인지는 시작 로그의 `[agent-user]` 줄에 나옵니다.
- **실행이 끝나면 그 실행이 띄운 프로그램도 모두 끝납니다.** 워커의 의도 하나, 채팅의 답변 하나가 실행 하나입니다. 작업을 일시정지하거나 지웠을 때와 시간이 다 됐을 때도 같습니다. 명령이 `&`·`nohup`·`setsid`로 뒤에 남긴 스캔이나 MCP 서버가 띄운 브라우저까지 찾아 끝내므로, 멈춘 작업이 대상에 요청을 더 보내지 않습니다. 앱이 비정상 종료했다가 다시 떠도 마찬가지입니다. 이렇게 끝낸 프로그램은 앱 로그의 `[agent-user]` 줄에 이름으로 남습니다. Docker 없이 macOS에서 실행하면 뒤에 남은 프로그램까지는 끝내지 못합니다.
- `test-observer`는 앱과 같은 이미지를 씁니다. 앱 이미지에 든 Node로 프록시 스크립트만 실행합니다.
- 지금 무엇이 떠 있는지는 `./scripts/local-status.sh`로 봅니다. Docker가 꺼져 있으면 그것부터 알립니다. 컨테이너가 떠 있는지 외에도 시험 대상이 격리되어 있는지, 에이전트 명령이 앱의 비밀값을 읽지 못하는지, OpenSearch 클러스터가 정상(green)인지, 감사 기록의 마지막 요청이 OpenSearch에 들어와 있는지, 저장해 둔 로그 연결의 인증서 지문이 지금 인증서와 같은지, 인증서와 백업이 오래되지 않았는지를 확인해 `!`로 알립니다.
- 저장소 루트의 다른 `docker-compose*.yml` 파일은 선택 실습 환경과 테스트용입니다. 파일별 용도는 [compose 파일 안내](docs/COMPOSE_FILES_KO.md)에 있습니다.

## 사용 범위와 문서

### ⚠️ 먼저 읽어 주세요 — 사용 범위와 국내법 고지

진단과 재검증은 본인이 소유하거나 명시적으로 허가받은 대상에만 실행하세요. 대상, 기간, 경로와 실행 자원 한도를 점검한 후 시작하고, 로그에 포함된 개인정보와 자격 증명을 신중히 취급하세요. 운영 환경의 탐지 규칙이나 차단 정책은 이 앱이 자동 배포하지 않습니다.

- [처음 시작하기](docs/GETTING_STARTED_KO.md): 비밀번호 정하기부터 첫 진단과 보고서까지 번호가 붙은 그림으로 따라 하기.
- [결과 읽고 분석하기](docs/READING_RESULTS_KO.md): 무엇부터 보고 어떻게 판단할지. 취약점, 방어 판정, 로그의 사건을 읽는 방법.
- [설치와 서버 운영](docs/INSTALL_GUIDE_KO.md): 내 PC·서버·인터넷이 없는 서버에 설치, 다른 PC에서 접속, 옮기기, 업데이트와 백업, 문제 해결.
- [화면별 사용 안내](docs/SCREEN_GUIDE_KO.md): 모든 화면의 구성과 사용 순서를 사이드바 순서대로 설명.
- [Offensive 진단 가이드](docs/OFFENSIVE_DIAGNOSIS_KO.md): 작업 입력 예시, 실행 중 확인할 항목, 결과 판독 기준.
- [CVE 점검과 개선 과정 보기](docs/CVE_CHECK_KO.md): 알려진 취약점을 찾고, 고칠 때마다 0건까지 줄어드는 과정을 작업에 남기는 방법.
- [취약점에서 방어 검증과 침해 조사까지](docs/FINDING_DEFENSE_INVESTIGATION_KO.md): 화면 순서, 로그 근거 준비, 결과 판독과 캡처.
- [자율 위협 헌팅 실행 가이드](docs/AUTONOMOUS_HUNTING_KO.md): 취약점 입력부터 로그 조회·근거 판정까지의 절차.
- [OpenSearch SIEM 사용 가이드](docs/OPENSEARCH_SIEM_GUIDE_KO.md): 연결 등록부터 대시보드 모니터링, 탐지 결과 확인, 침해 조사, 방어 검증, 규칙 개선까지 업무 흐름도와 화면 그림으로 설명.
- [OpenSearch 로그 연결 실습](docs/OPENSEARCH_PRACTICE_KO.md): 로컬 OpenSearch 컨테이너로 로그 연결·조사 검색, 탐지 규칙·탐지 결과·진단 실행 검증(SIEM), SIEM 대시보드 시험.
- [시연 데이터 준비와 초기화](docs/DEMO_DATA_KO.md): 시연에 쓸 로그·트래픽·진단 결과를 만들어 넣는 방법과 끝난 뒤 되돌리는 방법.
- [OrcaRouter Cyber Inference 프로필](docs/ORCAROUTER_PROVIDER_KO.md): OrcaRouter Cyber Inference 연결과 모델 선택.
- [자율 AI 공격 방어·탐지 가이드](docs/defense-ko.md): 방어자 관점의 관측 지점과 탐지 자료.
- [Defense & Detection Guide](docs/defense-en.md): 영문 방어·탐지 자료.
- [compose 파일 안내](docs/COMPOSE_FILES_KO.md): 저장소 루트의 `docker-compose*.yml` 파일마다 용도와 띄우는 방법.
- [배포 검증 증적](docs/RELEASE_EVIDENCE_KO.md): 공개 소스의 빌드·테스트·비밀값 제외 확인 범위.
- [분석·대응 개선 전후 근거](docs/IMPROVEMENT_EVIDENCE_KO.md): 같은 조건의 두 실제 작업으로 비교한 개선 전후 수치.
- [진단 품질 점수](docs/DIAGNOSIS_QUALITY_SCORE_KO.md): 실습 대상(Juice Shop)을 진단한 작업의 발견율·중복률·오탐률을 기준 목록과 과제 점수판으로 재는 방법.
- [보안 정책](SECURITY.md): AegisLoop 자체의 취약점을 비공개로 알리는 방법.

배포 검증 증적, 분석·대응 개선 전후 근거, compose 파일 안내, 보안 정책을 뺀 한국어 가이드는 앱에서도 읽을 수 있습니다. 사이드바 **공통 도구 → 도움말**의 첫 화면은 설치부터 규칙 개선까지를 일곱 단계 흐름으로 보여 주고, 가이드 본문에는 순서와 판단 기준을 그린 흐름 도식이 들어 있습니다. 거기서 문서나 하려는 일을 고르거나, SIEM 개요·로그 연결·방어 검증·침해 조사·자율헌팅 화면과 작업 상세의 CVE 개선·보고서 탭에 있는 **도움말** 버튼으로 해당 단계를 바로 엽니다. 상단 막대의 도움말 아이콘은 지금 보고 있는 화면의 설명을 엽니다. 앱에 싣는 문서 목록은 `web/src/data/help-docs.json`, 첫 화면의 사용 흐름은 `web/src/data/help-flow.json`이며, 빌드할 때 `docs/`의 원문과 그림을 복사합니다.

## 라이선스와 면책

AegisLoop는 원본 ARTEX 및 한국어판의 저작권 표시를 유지하며 [AGPL-3.0](LICENSE)으로 배포됩니다. 원본의 저장소(`Autumn-27/ARTEX`)는 지금 열리지 않습니다. 소프트웨어는 보증 없이 제공됩니다. 자세한 조건은 라이선스 파일을 확인하세요. 공개 이미지에 함께 든 오픈소스의 라이선스 원문은 이미지 안의 `/usr/share/doc/`에 있습니다(앱에 들어간 것은 그 아래 `artex/`). `skills/playwright-cli`는 Microsoft의 [playwright-cli](https://github.com/microsoft/playwright-cli)에 든 문서를 이 앱에 맞게 고친 것으로, [Apache-2.0](skills/playwright-cli/LICENSE)을 따릅니다.
