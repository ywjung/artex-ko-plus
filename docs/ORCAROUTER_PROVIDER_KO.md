# OrcaRouter Cyber Inference 프로필

AI 모델을 [OrcaRouter](https://www.orcarouter.ai)로 연결하는 방법입니다. **시스템 → LLM**의 형식 목록에 있는 `OrcaRouter Cyber Inference`를 다룹니다.

> **쉽게 말하면** OrcaRouter는 여러 AI 모델을 주소 하나와 키 하나로 쓰게 해 주는 중계 서비스(게이트웨이)입니다. 여기서 키를 발급받아 AegisLoop에 등록하고 활성으로 설정하면, 진단과 조사에 쓰는 모델 호출이 OrcaRouter를 거쳐 나갑니다. 다른 모델 서비스를 쓴다면 이 문서는 필요 없습니다.

바로 연결하려면 [확인 방법](#확인-방법)의 순서를 따르세요. 나머지 절은 값과 동작을 찾아보는 용도입니다.

허가된 범위에서 방어 검증·침해 조사·자율헌팅을 하는 보안 팀을 위한 연결입니다. `OrcaRouter Cyber Inference`는 이름이 붙은 **일반 제공자(named provider)** 입니다. 주소를 직접 적는 사용자 지정(custom) 엔드포인트 옵션이 아닙니다. 형식 목록·DB 스키마·모델 카탈로그·문서에 `orcarouter` 키워드로 따로 등록되어 있습니다.

## 연결 정보

| 항목 | 값 |
| --- | --- |
| 형식(provider id) | `orcarouter` |
| 표시 이름 | `OrcaRouter Cyber Inference` |
| API 기준 주소 | `https://api.orcarouter.ai/v1` |
| 인증 기준 주소 | `https://www.orcarouter.ai` |
| API 키 환경 변수 | `ORCAROUTER_API_KEY` (아래 [API 키](#api-키) 참고) |
| 키 형식 | `sk-orca-…` |
| 와이어 형식(주고받는 요청의 모양) | OpenAI Chat Completions (기존 OpenAI 어댑터 재사용) |

주소가 둘이고 하는 일이 다릅니다. 한쪽 주소로 다른 쪽을 추측해 쓰지 않습니다.

- **API 기준 주소**(`api.orcarouter.ai`): 모델 호출(추론)과 모델 목록 조회는 항상 이 주소로만 나갑니다.
- **인증 기준 주소**(`www.orcarouter.ai`): 사람이 브라우저로 들어가 키를 발급받는 곳입니다.

```mermaid
flowchart LR
    A["AegisLoop 서버<br/>LLM 프로필 orcarouter"] -->|"추론 · 모델 조회<br/>(API 키)"| B["api.orcarouter.ai/v1"]
    P["사람(브라우저)"] -->|"키 발급 · 계정 인증"| W["www.orcarouter.ai"]
```

## 모델

| 용도 | 모델 |
| --- | --- |
| 기본값 | `orcarouter/auto` |
| 일반 대체 모델 | `orcarouter/fusion`. 직접 고를 때 쓰는 이름입니다. 자동으로 넘어가지 않습니다 |
| 보안 팀 권장(비즈니스 인증 계정) | `orcacyber-ultra-1.0` (OrcaCyber Ultra), `orcacyber-zero-1.5` (OrcaCyber Zero) |

권장 보안 모델은 **권장 표시**일 뿐 기본값이 아닙니다. 실제로 호출할 수 있는지는 OrcaRouter가 그 계정에 내려 주는 모델 목록(카탈로그)이 정합니다. 보안 팀 대상 안내는 [OrcaRouter Cyber](https://www.orcarouter.ai/cyber)와 [Cyber 모델 카탈로그](https://www.orcarouter.ai/models?tier=cyber)를 참고하세요.

## 모델 목록은 실시간 카탈로그에서 가져옵니다

AegisLoop에는 정해 둔 모델 목록이 없습니다. 다음 호출의 응답만 기준으로 삼습니다.

```
GET https://api.orcarouter.ai/v1/models?capability=chat
Authorization: Bearer sk-orca-…
```

그래서 프로필 화면의 **모델** 칸은 직접 적는 칸이 아니라 이 카탈로그로 채워지는 드롭다운입니다. 키를 입력했거나 저장한 상태에서 옆의 **API에서 사용 가능한 모델 불러오기** 버튼을 눌러야 채워집니다.

```mermaid
sequenceDiagram
    autonumber
    participant U as 브라우저(LLM 설정)
    participant A as AegisLoop 서버
    participant O as api.orcarouter.ai
    U->>A: API에서 사용 가능한 모델 불러오기
    A->>O: GET /v1/models?capability=chat (API 키는 서버만 사용)
    O-->>A: 이 계정에 내려오는 카탈로그
    A-->>U: 텍스트 계열 모델만 남긴 목록
    Note over U,A: 조회가 실패하거나 비면 목록도 비고 안내가 나옵니다
```

목록에는 글로 대화하는 모델만 남깁니다.

1. `supported_endpoint_types`에 텍스트 계열(`openai`, `anthropic`, `gemini`, `openai-response`)이 하나도 없는 항목은 제외합니다.
2. `image-generation`, `openai-video`, `jina-rerank`, `embeddings` 전용 항목은 채팅 카탈로그에 섞여 있어도 제외합니다.
3. 무엇을 할 수 있는지 적혀 있지 않은 항목은 추측하지 않고 제외합니다(fail-closed).

모델이 보이지 않을 때는 이렇게 합니다.

| 상황 | 뜻과 할 일 |
| --- | --- |
| 목록이 비어 있고 실패 안내가 나옴 | 카탈로그 조회가 실패했거나 비어 있습니다. 키와 네트워크를 확인하고 다시 불러오세요. 이미 저장한 모델은 그대로 쓸 수 있습니다 |
| 이미 고른 모델이 목록에서 빠짐 | 선택은 그대로 남습니다. 모델이 종료됐을 수 있으니 **연결 테스트**로 확인하고 다시 고르세요 |

백엔드는 `POST /api/llm/models`(관리 API)에서 같은 카탈로그를 조회합니다. API 키는 서버에서만 사용하므로 브라우저가 키를 직접 다루지 않습니다.

## API 키

- 저장된 키는 화면에서 가려서 표시하며(`sk-orca-…` 입력 예시), 전체 값은 다시 보여 주지 않습니다.
- 키에 줄바꿈처럼 요청 헤더를 깨뜨리는 문자가 있으면 헤더로 전달하지 않습니다.
- 키는 URL·로그·증적·Git 기록에 남기지 않습니다.
- `401` 응답은 키를 다시 발급받아야 한다는 뜻입니다.

환경 변수 `ORCAROUTER_API_KEY`는 다음 두 조건이 모두 맞을 때만 읽습니다.

- 화면에서 활성으로 설정한 모델이 하나도 없음
- `ARTEX_LLM_PROVIDER=orcarouter`

이 저장소의 Compose 파일은 이 값을 컨테이너에 넘기지 않습니다. Docker로 쓸 때는 화면에서 키를 등록하세요.

## 확인 방법

1. **시스템 → LLM → 새로 만들기**에서 형식을 `OrcaRouter Cyber Inference`로 선택합니다.
2. 연결 주소는 기본값 `https://api.orcarouter.ai/v1`을 그대로 사용합니다.
3. 발급받은 `sk-orca-…` 키를 입력하고 **API에서 사용 가능한 모델 불러오기**를 누릅니다. **모델** 드롭다운이 실제 카탈로그 항목으로 채워지는지 확인합니다.
4. **연결 테스트**로 실제 응답을 확인한 뒤 저장합니다.
5. 카드에서 **활성으로 설정**을 누릅니다. 저장만 해서는 쓰이지 않습니다.

이 프로필은 승인된 범위의 보안 검증 작업을 위한 추론 연결입니다. 허가되지 않은 대상에는 실행하지 않습니다.
