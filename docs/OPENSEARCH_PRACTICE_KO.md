# OpenSearch 로그 연결 실습

로컬 OpenSearch 단일 노드를 띄워 **Defensive → 로그 연결**의 OpenSearch 연결을 실제 엔진으로 시험합니다. 조사(investigation) 로그 검색뿐 아니라, OpenSearch를 SIEM처럼 써서 탐지 규칙·탐지 결과·진단 실행 검증·규칙 평가까지 확인할 수 있습니다. 운영용 구성이 아니라 실습용입니다.

처음 쓴다면 업무 순서와 화면 그림으로 설명한 [OpenSearch SIEM 사용 가이드](OPENSEARCH_SIEM_GUIDE_KO.md)를 먼저 보세요. 이 문서는 구성 값과 동작 방식을 정리한 참고 자료입니다.

## 구성

| 구성 요소 | 주소 | 역할 |
| --- | --- | --- |
| `opensearch` | ARTEX 앱: `https://practice-opensearch:9200`(`https://opensearch:9200`도 같은 곳입니다)<br>호스트: `https://127.0.0.1:9201` | OpenSearch 2.19.9 단일 노드. 보안 플러그인(TLS·인증)을 켠 상태 |
| `log-shipper` | (내부) | Fluent Bit. 감사 프록시의 Juice Shop 요청 로그를 별칭 `practice-juice-shop`의 쓰기 인덱스(`practice-juice-shop-YYYY.MM.dd-00000N`)로 보냄 |
| `dashboards` | `http://127.0.0.1:5602` | OpenSearch Dashboards 2.19.9. SIEM 개요 대시보드와 Discover, Security Analytics 화면 |
| 탐지기 `artex-practice-juice-shop`, `artex-practice-juice-shop-2` | (내부) | Security Analytics 탐지기. 로그 유형 `artex_web`의 Sigma 규칙 11개를 [10개씩 나눠](#탐지기-하나에-규칙-10개까지) 담고, 실제 요청 로그를 1분마다 검사 |
| `practice-sample-web` 인덱스 | (내부) | 바로 시험할 수 있는 샘플 요청·경보 52건. 모두 `sample: true`이며, 탐지 규칙 11개가 모두 한 건 이상 걸립니다 |

호스트 포트가 9200·5601이 아니라 9201·5602인 이유는 다른 실습 스택이 9200·5601을 쓸 수 있기 때문입니다.

```mermaid
flowchart TD
    C["ARTEX 에이전트 ·<br/>호스트의 브라우저와 스크립트"] -->|"요청"| P["감사 프록시"]
    P -->|"그대로 전달<br/>(승인한 차단은 403)"| J["Juice Shop<br/>실습 대상"]
    P -->|"요청 로그"| F["log-shipper<br/>(Fluent Bit)"]
    F -->|"별칭 practice-juice-shop"| O[("OpenSearch<br/>practice-juice-shop-*")]
    D["탐지기<br/>Sigma 규칙 11개 · 1분마다"] <-->|"검사 · 탐지 결과"| O
    O -->|"조회 전용 계정"| X["ARTEX<br/>로그 연결 · SIEM 개요"]
    O --> K["Dashboards<br/>127.0.0.1:5602"]
```

*요청 하나가 로그와 탐지 결과가 되어 ARTEX에 보이기까지의 경로입니다.*

## 시작

ARTEX 앱(`./scripts/local-start.sh`)이 실행 중인 상태에서 다음을 실행합니다.

```bash
./scripts/opensearch-start.sh
```

스크립트가 하는 일은 다음과 같습니다. 여러 번 실행해도 안전합니다.

- 관리자·조회·수집기 비밀번호를 만들어 `.local-runtime/practice-opensearch/`에 보관합니다. 이미 있으면 그대로 씁니다.
- OpenSearch가 쓸 인증서(루트 CA, 노드 인증서, 관리용 클라이언트 인증서)를 이 기기에서 만들어 `.local-runtime/practice-opensearch/tls/`에 둡니다. 이미 있으면 그대로 씁니다. OpenSearch 이미지에 든 데모 인증서와 데모 계정은 쓰지 않습니다.
- OpenSearch를 띄우고 조회 전용 계정 `artex_reader`, 수집기 계정 `practice_writer`, 인덱스 템플릿과 인제스트 파이프라인을 적용합니다. 인제스트 파이프라인은 쿼리 문자열과 본문 필드의 정규화한 사본(`query_norm`, `body_fields_norm`)도 더합니다(아래 [SIEM으로 쓰기](#siem으로-쓰기-탐지-규칙과-탐지-결과)). 원래 필드는 그대로 두고 새로 들어오는 로그에만 붙으므로 다시 색인하지 않습니다.
- 샘플 인덱스를 현재 시각 기준으로 다시 만듭니다.
- 노드가 하나이므로 인덱스의 복제본 수를 0으로 맞춥니다. 복제본을 둘 곳이 없으면 클러스터가 계속 yellow로 남아 실제 문제와 구분되지 않기 때문입니다.
- 요청 로그 별칭 `practice-juice-shop`과 그 쓰기 인덱스(`practice-juice-shop-<날짜>-000001`)를 만듭니다. 수집기는 이 별칭으로 쓰고, 정책 `artex-live-rollover`가 하루마다 새 쓰기 인덱스(`…-000002`, `…-000003`)로 넘깁니다. 예전 버전이 날짜마다 만든 인덱스(`practice-juice-shop-<날짜>`)는 별칭에 남아 그대로 검색됩니다.
- 보존 기간을 정합니다. 요청 로그 인덱스와 OpenSearch 감사 로그는 90일 뒤에 지워집니다. 기간을 바꾸려면 `ARTEX_PRACTICE_OS_RETENTION_DAYS=30 ./scripts/opensearch-start.sh`처럼 실행합니다.
- Security Analytics에 로그 유형 `artex_web`, `lab/practice-opensearch/siem-rules/`의 Sigma 규칙, 탐지기 `artex-practice-juice-shop`(규칙이 10개를 넘으면 `-2`, `-3`까지 나눔)을 만듭니다. 규칙 파일이 바뀌지 않았으면 그대로 둡니다. 별칭에 쓰기 인덱스를 처음 만든 경우에는 탐지기도 새로 만듭니다.
- Dashboards 서버 계정(`kibanaserver`)의 비밀번호를 생성한 값으로 맞추고 Dashboards를 띄웁니다. 인덱스 패턴 `practice-juice-shop-*`(기본)과 `practice-sample-web`, 대시보드 **ARTEX 실습 SIEM 개요**를 만듭니다.
- 앱 안에서 `https://practice-opensearch:9200`에 접속되는지 확인합니다. OpenSearch는 앱과 같은 compose 스택(`artex-local`)의 서비스로 뜨므로 네트워크를 따로 연결하지 않습니다.
- 켜 둔 것으로 표시해, 그 뒤로는 `./scripts/local-start.sh`가 스택과 함께 띄우게 합니다.
- 예전 방식(스택과 따로 된 `artex-practice-opensearch` 프로젝트)으로 쓰던 데이터가 있으면 처음 한 번 이 스택의 볼륨으로 복사해 그대로 이어 씁니다. 예전 볼륨은 지우지 않고, 지우는 명령을 마지막에 알려 줍니다.
- ARTEX에 로그 연결 **실습 OpenSearch**를 등록합니다. 처음 한 번만 하며, 같은 이름이나 주소의 연결이 이미 있으면 그대로 둡니다. 화면에서 고치거나 지운 연결을 되돌려 놓지 않습니다.
- 마지막에 연결 정보를 출력하고 `.local-runtime/practice-opensearch/connection.txt`에도 저장합니다.

이미지가 없으면 처음 한 번 `opensearchproject/opensearch:2.19.9`(약 2 GB), `opensearchproject/opensearch-dashboards:2.19.9`(약 2.4 GB), `fluent/fluent-bit:5.2.2`(약 170 MB)을 받습니다.

## ARTEX에 연결 등록

`./scripts/opensearch-start.sh`가 **실습 OpenSearch** 연결을 자동으로 등록하므로 보통은 할 일이 없습니다. 자동으로 등록되는 연결에는 실제 요청 로그의 감사로그 스트림(`practice-juice-shop-*` · `juice_shop.audit`)과 탐지 결과 스트림(탐지 로그 유형 `artex_web`) 두 개만 있고, 샘플 인덱스와 Dashboards 주소는 들어 있지 않습니다. **Defensive → 로그 연결**의 **저장된 연결**에 있는지 확인하고 **연결 테스트**를 누르세요.

샘플 데이터까지 조회하거나 **Discover에서 열기**를 쓰려면 저장된 연결을 고쳐 아래 값을 더합니다. 연결을 지웠거나 다른 이름으로 하나 더 만들 때도 **연결 추가** 양식에 같은 값을 입력합니다.

| 항목 | 값 |
| --- | --- |
| 연결 종류 | OpenSearch |
| OpenSearch API 주소 (HTTPS) | `https://practice-opensearch:9200` |
| 인증서 SHA-256 지문 | 스크립트가 출력한 값 (`connection.txt`) |
| 인증 방식 | **사용자 이름 · 비밀번호**를 고르고 `artex_reader` / `cat .local-runtime/practice-opensearch/reader.password` 출력값 |
| 시각 필드 · 데이터셋 필드 | 기본값 `@timestamp` · `event.dataset` |
| 검증 ID 필드 · 차단·허용 결과 필드 | 기본값 `artex_verification_id` · `action` |
| Dashboards 주소 (선택) | `http://127.0.0.1:5602` — SIEM 상세 추적의 **Discover에서 열기**에 씁니다 |

직접 등록할 때는 로그 스트림을 다음 다섯 개로 넣습니다. 자동으로 등록된 연결에는 셋째와 다섯째만 있습니다. 마지막 스트림은 **경보 추가**를 누른 뒤 **탐지 로그 유형 (선택)**에 `artex_web`을 입력합니다.

| 인덱스·패턴 | 데이터셋 | 종류 | 내용 |
| --- | --- | --- | --- |
| `practice-sample-web` | `practice.sample.audit` | 감사 | 샘플 요청 |
| `practice-sample-web` | `practice.sample.alert` | 경보 | 샘플 `/ftp` 경보 |
| `practice-juice-shop-*` | `juice_shop.audit` | 감사 | 감사 프록시 실제 요청 로그 |
| `practice-juice-shop-*` | `juice_shop.alert` | 경보 | 감사 프록시 실제 `/ftp` 경보 |
| `practice-juice-shop-*` | (비움) · 탐지 로그 유형 `artex_web` | 경보 | Security Analytics 탐지기의 탐지 결과 |

저장한 뒤 **연결 테스트**, **인덱스 찾기**, 각 스트림의 **스트림 확인**을 눌러 봅니다. 실제 로그를 아직 쌓지 않았다면 `practice-juice-shop-*` 스트림은 **검색 가능 · 최근 15분 내 이벤트 없음 (인덱스가 없다는 뜻은 아님)**으로 나옵니다. 시작 스크립트가 쓰기 인덱스를 미리 만들어 두기 때문이며 정상입니다. "인덱스 패턴과 일치하는 인덱스가 없습니다"가 나오면 인덱스·패턴을 잘못 적은 것입니다.

## 조사로 확인

취약점 상세의 **침해 조사** 탭에서 **로그 연결 직접 조회 (Splunk·OpenSearch)**를 고르고 위 연결을 선택합니다.

- 대상 `juice-shop:3000`, 경로 범위 `/ftp`, 기간은 최근 3시간으로 지정합니다.
- **로그 연결 조회 조건 미리보기**에서 실제로 실행될 OpenSearch 검색식(JSON)을 확인한 뒤 **연결 로그 근거 조회·저장**을 누릅니다.
- **데이터셋 범위**는 비워 둡니다. 비어 있으면 연결의 모든 스트림을 조회하고, 값을 넣으면 그 데이터셋의 스트림만 조회하므로 데이터셋이 없는 탐지 결과 스트림은 빠집니다. 탐지 결과가 포함되면 미리보기에 `findings` 항목이 나옵니다.
- 샘플 스트림(`practice-sample-web`)을 등록했고 실제 로그가 아직 없다면 `/ftp` 요청 8건과 경보 8건이 근거로 저장됩니다. 자동으로 등록된 연결에는 샘플 스트림이 없으므로 샘플은 조회되지 않습니다. `/ftp` 밖의 요청은 경로 범위로 제외됩니다.
- 샘플 시각은 스크립트를 실행한 때를 기준으로 최근 3시간 안에 흩어져 있습니다. 시간이 꽤 지났다면 `./scripts/opensearch-start.sh`를 다시 실행해 샘플을 새로 만들거나 조사 기간을 넓히세요.

필드 매핑은 기본값(`id`, `target`, `path`, `source_ip`, `user`, `session`, `action`, `status`, `event_kind`, `artex_verification_id`)과 실습 로그 필드가 같아 바꿀 필요가 없습니다.

## 실제 Juice Shop 로그 쌓기

실습 대상 Juice Shop과 그 앞의 감사 프록시는 스택과 함께 기본으로 뜹니다. 따로 켤 것이 없습니다. ARTEX가 `http://juice-shop:3000`으로 보내는 요청은 항상 감사 프록시 → Juice Shop 경로로 갑니다. 호스트에서 직접 요청을 보내 보려면 `http://127.0.0.1:8791`(감사 프록시)을 사용합니다. 이후 ARTEX의 진단·방어 검증 요청이 `evidence-local/juice-shop-defense/logs`에 기록되고, 수집기가 몇 초 안에 별칭 `practice-juice-shop`의 쓰기 인덱스(`practice-juice-shop-YYYY.MM.dd-00000N`)로 보냅니다. 인제스트 파이프라인이 `@timestamp`, `target`(`juice-shop:3000`), `event.dataset`(`juice_shop.audit`·`juice_shop.alert`)을 채웁니다. 프록시가 매긴 이벤트 `id`를 문서 ID로 쓰므로 다시 읽어도 중복되지 않습니다.

프록시는 요청마다 `method`, `path`, `status`, `action`, `source_ip`(출발지 주소, 아래 참고), `user_agent`(출력 가능한 문자 256자까지), `artex_verification_id`(ARTEX 실행 UUID 헤더가 올바를 때)를 기록합니다. 실습 대상이 응답했으면 넘겨준 응답 본문의 크기(바이트)도 `response_bytes`에 적습니다. 내용은 남기지 않습니다. SIEM 개요는 이 값과 상태 코드로 공격이 거부됐는지, 평소보다 큰 응답을 받아 갔는지 가릅니다([공격 시도와 성공 응답](OPENSEARCH_SIEM_GUIDE_KO.md#공격-시도와-성공-응답)). 이 필드가 없던 예전 프록시라면 `./scripts/local-start.sh`가 컨테이너를 다시 만들고, `./scripts/opensearch-start.sh`가 이미 있는 인덱스에 매핑(`long`)을 더합니다. 쿼리 문자열은 `query`에 기록하되, 이름에 token·password·secret·key·session·jwt·code 등이 들어간 파라미터의 값은 `***`로 가립니다(`token=***&q=hello`). 공격 구문이 담기는 `q=` 같은 값은 그대로 남습니다. 요청 본문은 일부만 `body_fields`에 `이름=값&...` 꼴로 남깁니다. 로그인(`POST /rest/user/login`)의 `email`(SQL 인젝션 로그인 우회)과 피드백(`POST /api/Feedbacks`)의 `comment`(저장형 XSS)는 항상 남기고, 다른 JSON 필드는 값에 공격 구문에 쓰이는 문자나 단어(`<`, `'`, `=`, `union` 등)가 있을 때만 남깁니다. 비밀번호(재설정 때의 `new`·`repeat` 포함)·토큰·보안 답변·카드 번호 필드는 값과 상관없이 남기지 않고, 중첩된 값은 보지 않습니다. 로그인 `email`이 이메일 주소 꼴이면 소문자로 바꿔 `user`(계정)에도 적습니다. SIEM 개요가 [계정을 노린 로그인 공격](OPENSEARCH_SIEM_GUIDE_KO.md#계정을-노린-로그인-공격)을 찾는 필드이며, SQL 인젝션처럼 주소가 아닌 값은 계정으로 적지 않습니다. JSON이 아니거나 16KiB가 넘는 본문은 필드를 읽지 않고, 넘는 경우 `body_too_large: true`만 적습니다. 항상 남길 필드는 `scripts/practice-audit-proxy.mjs`의 `RECORDED_FIELDS`, 남기지 않을 이름은 `SECRET_FIELD`, 공격으로 보는 값은 `SUSPICIOUS`에 있습니다.

브라우저는 쿠키를 보낼 때 포트를 구별하지 않습니다. 그래서 `localhost:8787`에 로그인한 브라우저로 `localhost:3000`을 열면 AegisLoop의 로그인 쿠키도 함께 갈 수 있습니다. 프록시는 이 쿠키(`artex_session_8787`처럼 포트가 붙은 이름과 예전 버전의 `artex_token`)를 지우고 넘기므로, 일부러 취약하게 만든 실습 대상에는 닿지 않습니다.

### 출발지 주소와 X-Forwarded-For

`source_ip`는 기본적으로 프록시가 본 TCP 상대 주소입니다. 실습 포트는 이 기기(127.0.0.1)에만 열려 있고, Docker는 호스트에서 들어온 연결의 주소를 네트워크 게이트웨이 주소(예: `10.210.1.1`)로 바꿉니다. 그래서 브라우저·점검 스크립트·sqlmap 등 호스트에서 보낸 요청은 모두 그 주소 하나로 보입니다. 실제로도 출발지는 이 기기 하나뿐이라 틀린 값은 아니지만, 출발지별 이상 징후(인증 실패 반복, 경로 탐색)는 한데 묶입니다. ARTEX가 `http://juice-shop:3000`으로 보내는 요청은 ARTEX 컨테이너 주소로 보입니다.

| 필드 | 언제 | 뜻 |
| --- | --- | --- |
| `source_ip` | 항상 | 출발지. 믿는 앞단을 거친 요청이면 그 앞단이 `X-Forwarded-For`에 적은 클라이언트 주소, 아니면 TCP 상대 주소 |
| `peer_ip` | 믿는 앞단을 거친 요청 | TCP 상대 주소, 곧 앞단의 주소 |
| `forwarded_for` | 요청에 `X-Forwarded-For`가 있을 때 | 헤더 원문(출력 가능한 문자 256자까지). `peer_ip` 없이 이 필드만 있으면 클라이언트가 **주장한** 주소일 뿐입니다. 차단·횟수 제한을 피하려고 주소를 꾸민 흔적일 수 있습니다 |

```mermaid
flowchart TD
    A["요청 도착"] --> B{"TCP 상대 주소가<br/>믿는 앞단인가?"}
    B -- "아니요(기본: 아무도 믿지 않음)" --> C["source_ip = TCP 상대 주소<br/>헤더가 있으면 forwarded_for 에 원문만 남김"]
    B -- "예" --> D["X-Forwarded-For 를 오른쪽부터 읽어<br/>믿는 앞단의 주소를 건너뜀"]
    D --> E{"주소가 아닌 값이<br/>끼어 있나?"}
    E -- "예" --> C
    E -- "아니요" --> G["source_ip = 처음 나오는 다른 주소<br/>peer_ip = 앞단의 주소"]
```

*출발지 주소를 정하는 순서입니다.*

- **믿는 앞단 지정**: 감사 프록시 앞에 역방향 프록시나 부하 분산기를 둔다면, 그 주소나 CIDR을 `ARTEX_PRACTICE_TRUSTED_PROXIES`에 쉼표로 적습니다(`.env.local`이나 셸 환경 변수). 비워 두면(기본) 아무도 믿지 않습니다.
- **읽는 방법**: 헤더를 오른쪽부터 읽어 믿는 앞단의 주소를 건너뛰고, 처음 나오는 다른 주소를 클라이언트로 봅니다. 각 앞단은 받은 연결의 주소를 오른쪽에 덧붙이므로, 그보다 왼쪽 값은 클라이언트가 써 넣은 것이라 믿지 않습니다. 주소가 아닌 값이 끼어 있으면 헤더를 쓰지 않고 TCP 상대 주소를 기록합니다.
- **여러 출발지 연습**: `ARTEX_PRACTICE_TRUSTED_PROXIES=gateway`로 시작하면 게이트웨이(호스트에서 들어온 요청)를 앞단으로 봅니다. 이때는 이 기기의 어떤 프로그램이든 헤더로 출발지를 정할 수 있으니 연습할 때만 켭니다.

  ```bash
  ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh
  python3 -I scripts/practice-sectest.py --forwarded-for 198.51.100.7
  python3 -I scripts/practice-traffic.py     # 출발지 여러 곳의 트래픽(아래 "여러 출발지 트래픽 만들기")
  ./scripts/local-start.sh        # 연습이 끝나면 기본값(아무도 믿지 않음)으로
  ```

  프록시 로그(`docker compose --env-file .env.local -f docker-compose.local.yml logs test-observer`)의 `X-Forwarded-For` 줄에 지금 믿는 주소가 나옵니다.
- 프록시는 헤더를 바꾸지 않고 Juice Shop에 그대로 넘깁니다. 실습 대상이 보는 요청은 클라이언트가 보낸 그대로입니다.
- **승인한 출발지 차단**: ARTEX의 SIEM 개요에서 막도록 승인한 출발지는 프록시가 Juice Shop에 넘기지 않고 `403`으로 돌려보내며, 로그에 `action: blocked`, `observed_from: proxy_block`, `block_id`(ARTEX의 차단 번호)로 남깁니다. 프록시는 앱이 쓰는 `data/practice-blocklist/blocklist.json`을 읽기 전용으로 붙여 2초마다 바뀌었는지 보고, 끝나는 시각이 지난 항목은 스스로 건너뜁니다. 파일이 깨지면 그 전 목록으로 계속 막고 상태 응답(`/__artex_health`)에 오류를 적습니다. 상태 응답에는 차단 번호와 적용 시각, 게이트웨이만 나오고 막은 주소는 나오지 않습니다. 막는 기준은 위 `source_ip`라서, 믿는 앞단을 켠 동안에는 헤더가 정한 출발지를 막고 헤더를 바꾸면 피할 수 있습니다. 사용법은 [실습 프록시 차단](OPENSEARCH_SIEM_GUIDE_KO.md#실습-프록시-차단)에 있습니다.

잘 알려진 Juice Shop 취약점을 한 번에 찔러 보고 결과를 표로 보려면 점검 스크립트를 씁니다. 기본 대상은 감사 프록시를 거치는 이 설치의 실습 대상(보통 `http://127.0.0.1:3000`)이라, 점검 요청이 그대로 로그와 탐지 규칙으로 이어집니다.

```bash
python3 -I scripts/practice-sectest.py                 # 표로 결과 보기
python3 -I scripts/practice-sectest.py --json 결과.json # JSON 으로도 저장
python3 -I scripts/practice-sectest.py --no-auth-noise  # 로그인 실패 만들기 생략
python3 -I scripts/practice-sectest.py --forwarded-for 198.51.100.7  # X-Forwarded-For 붙이기
```

- 점검 항목은 버전 노출, SQL 인젝션 로그인 우회, SQL 오류 노출, `/ftp` 노출, 관리 설정 노출, `/metrics` 노출, 보안 헤더, 검색어 반사(XSS), 로그인 실패 만들기(5회)입니다. 읽기 위주이고 계정을 만들거나 바꾸지 않습니다. 일부러 취약하게 만든 실습 대상에만 쓰세요.
- 모든 요청의 User-Agent는 `artex-sectest/1.0 (practice; run=<실행 ID>)`입니다. 실행할 때 출력되는 `user_agent:"…"` 검색식을 Discover에 넣으면 그 실행의 요청만 보이고, `user_agent:artex-sectest*`로는 모든 점검 요청이 보입니다.
- 버전 노출과 관리 설정 노출 점검은 브라우저가 아닌 프로그램의 요청이라 규칙 *Application settings read outside a browser*에 걸립니다.
- SQL 인젝션 로그인 우회는 프록시가 남기는 로그인 `email`(`body_fields`)로 규칙 *SQL injection attempt*에 걸립니다. SQL 오류 노출 점검의 따옴표 하나(`'`)는 걸리지 않습니다.
- 기본 대상의 포트는 이 폴더의 설치를 따릅니다(`.env.local`의 `ARTEX_PRACTICE_PORT`, 없으면 3000). 대상에 닿지 못하면 종료 코드 2로 끝납니다. 그 밖에는 취약점이 있어도 0입니다(점검은 보고서이며 통과·실패 기준이 아닙니다).

### 여러 출발지 트래픽 만들기

호스트에서 보낸 요청은 모두 게이트웨이 주소 하나로 기록되므로, 출발지 상위 목록과 출발지별 이상 징후를 연습할 거리가 없습니다. 트래픽 발생기는 요청마다 `X-Forwarded-For`로 출발지를 정해, 평범한 방문자 여럿과 공격 출발지 13곳이 섞인 트래픽을 보냅니다. 프록시가 게이트웨이를 믿을 때만 쓸모가 있으므로 위의 **여러 출발지 연습**처럼 켜고 씁니다.

```bash
ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh
python3 -I scripts/practice-traffic.py                # 3분에 걸쳐 보냄
python3 -I scripts/practice-traffic.py --minutes 0    # 한꺼번에 보냄(요청 급증도 생길 수 있음)
python3 -I scripts/practice-traffic.py --visitors 30  # 방문자 출발지 수(기본 10)
python3 -I scripts/practice-traffic.py --dry-run      # 보내지 않고 출발지·요청 계획만 표로
./scripts/local-start.sh                              # 연습이 끝나면 기본값으로
```

| 출발지 | 보내는 요청 | SIEM에서 보이는 것 |
| --- | --- | --- |
| 방문자(기본 10곳, 그중 하나는 IPv6) | 상품 검색·리뷰·언어 목록 같은 평범한 탐색 4–12건. 셋 중 하나쯤은 로그인을 한 번 틀림 | 출발지 상위 목록, 출발지 수 |
| 로그인 대입 | 틀린 비밀번호로 로그인 24회(모두 401) | 이상 징후 **인증 실패 반복**, 탐지 규칙 *Login failure* |
| 계정 집중(8곳) | 출발지마다 같은 계정에 틀린 비밀번호로 로그인 3회(합쳐서 24회, 모두 401) | 이상 징후 **한 계정에 여러 출발지**. 출발지마다 3회뿐이라 인증 실패 반복에는 나오지 않습니다 |
| 계정 훑기 | 서로 다른 계정 15개에 틀린 비밀번호로 한 번씩 로그인(모두 401) | 이상 징후 **한 출발지가 여러 계정**. 실패가 20회 미만이라 인증 실패 반복에는 나오지 않습니다 |
| 경로 탐색 | `/ftp` 백업 파일, `/encryptionkeys`·`/support/logs`의 없는 파일 등 36곳(4xx 32건) | 이상 징후 **경로 탐색(스캔) 의심**, 탐지 규칙 *FTP directory access*·*Backup or confidential file probe* |
| sqlmap | 검색어에 SQL 인젝션 10건(처음 두 건은 평범한 값과 따옴표 하나) | 이상 징후 **공격 도구 User-Agent**, 탐지 규칙 *Scanner user agent*(10건)·*SQL injection attempt*(8건) |
| Nuclei | 관리 설정·`/metrics`·키 파일·경로 이동 시도 10건 | 이상 징후 **공격 도구 User-Agent**, 탐지 규칙 *Scanner user agent*·*Administrative API access*·*Application settings read outside a browser*·*Path traversal attempt* |

- 출발지는 실행마다 문서용 예약 대역(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`)에서 새로 고릅니다. 실제 호스트를 가리키지 않으며, 대시보드 샘플 데이터가 쓰는 주소는 피합니다. `--seed 숫자`를 주면 같은 출발지와 순서를 다시 만듭니다.
- 이 대역에는 위치 정보가 없어 Dashboards의 **지역·출처** 구역은 계속 샘플 데이터로만 채워집니다.
- 보내기 전에 요청 하나를 먼저 보내고 감사 로그(`evidence-local/juice-shop-defense/logs/audit.jsonl`)에서 프록시가 그 출발지를 `source_ip`로 적었는지 확인합니다. 믿지 않거나, 그 요청이 이 폴더의 감사 로그에 남지 않으면(같은 기기의 다른 설치로 보낸 것) 나머지를 보내지 않고 종료 코드 3으로 끝납니다. 기본 대상의 포트는 이 폴더의 `.env.local`을 따릅니다. 대상에 닿지 못하면 2입니다.
- 이 기기나 사설망의 대상에만 보냅니다(`--target`이 공인 주소면 거부). 계정을 만들거나 바꾸지 않으며, 상태를 바꾸는 요청은 로그인 시도뿐입니다.
- 끝나면 출발지별로 보낸 요청 수와 응답 상태를 표로 보여 줍니다. 대상이 예상과 다르게 응답해 이상 징후 기준(인증 실패 20회, 한 계정에 출발지 5곳, 한 출발지에 계정 10개, 경로 25곳·4xx 20건)에 못 미치면 그렇다고 알려 줍니다.
- Discover에서는 `peer_ip:*`로 믿는 앞단을 거쳐 들어온 요청만 볼 수 있습니다.
- 출발지를 실행마다 새로 고르므로 이상 징후 목록에는 **처음 보는 출발지**로 표시됩니다. 같은 이유로 출발지에 건 [무시 규칙](OPENSEARCH_SIEM_GUIDE_KO.md#이상-징후-무시-규칙)은 다음 실행에 적용되지 않습니다(`--seed`로 같은 출발지를 쓰면 적용됨). 공격 도구 신호는 User-Agent가 대상이라 다음 실행에도 적용됩니다.

## SIEM으로 쓰기: 탐지 규칙과 탐지 결과

OpenSearch Security Analytics가 SIEM의 탐지 엔진 역할을 합니다. 탐지기 `artex-practice-juice-shop`과 `artex-practice-juice-shop-2`는 별칭 `practice-juice-shop`에 새로 들어온 요청 로그를 1분마다 검사하고, 규칙에 맞는 문서마다 탐지 결과(finding)와 경보를 남깁니다.

탐지기는 별칭의 **쓰기 인덱스**에서 어디까지 읽었는지를 기억하고, 롤오버로 쓰기 인덱스가 바뀌면 새 인덱스로 따라갑니다. 그래서 로그는 반드시 별칭으로 써야 합니다. 예전 구성은 수집기가 날짜별 인덱스에 직접 쓰고 별칭에는 쓰기 인덱스가 없었기 때문에, 탐지기가 1분마다 실행되어도 새 요청을 하나도 검사하지 않아 탐지 결과가 0건에 머물렀습니다. 이런 설치는 `./scripts/opensearch-start.sh`를 한 번 다시 실행하면 쓰기 인덱스와 탐지기가 새로 만들어집니다. 탐지기는 만들어진 뒤 들어온 로그만 검사하므로 그 전 요청은 탐지 결과가 되지 않습니다(ARTEX의 SIEM 개요는 이런 요청을 [소급 탐지](OPENSEARCH_SIEM_GUIDE_KO.md#지난-로그-다시-검사)로 따로 찾아 보입니다).

| 규칙 (파일) | 수준 | 조건 |
| --- | --- | --- |
| SQL injection attempt (`sql_injection.yml`) | high | 쿼리 문자열이나 본문 필드(로그인 `email`)에 `' or `·`union select`·`AND 1=`·`ORDER BY`·`sleep(` 같은 SQL 인젝션 구문 |
| Cross-site scripting attempt (`xss_attempt.yml`) | high | 쿼리 문자열이나 본문 필드(피드백 `comment`)에 `<script`·`onerror=`·`javascript:` 같은 스크립트 삽입 구문 |
| Backup or confidential file probe (`sensitive_file_probe.yml`) | high | 경로가 `.bak`·`.kdbx`·`.gg`·`.pyc`·`.sql`로 끝나거나 `%00` 포함 |
| Path traversal attempt (`path_traversal.yml`) | medium | 쿼리 문자열에 `../`·`etc/passwd`·`php://` 같은 경로 탐색 구문 |
| Administrative API access (`admin_api_access.yml`) | medium | `/rest/admin/`·`/api/Users` 경로. 화면이 열릴 때마다 스스로 읽는 `/rest/admin/application-configuration`·`application-version`(GET)은 뺍니다 |
| Two-factor secret read outside a browser (`two_factor_secret.yml`) | medium | 브라우저가 아닌 프로그램이 부른 `/rest/2fa/status`. 응답에 2단계 인증 설정용 비밀값이 들어 있습니다 |
| Continue code used outside a browser (`continue_code.yml`) | medium | 브라우저가 아닌 프로그램이 부른 `/rest/continue-code`와 그 아래 경로(코드를 받는 GET, 진행 상태를 바꾸는 `PUT …/apply/코드`) |
| Scanner user agent (`scanner_user_agent.yml`) | medium | User-Agent에 sqlmap·Nikto·Nuclei·ffuf·DirBuster 등 도구의 기본 User-Agent 문자열 |
| Application settings read outside a browser (`settings_read.yml`) | low | 브라우저가 아닌 프로그램이 읽은(GET) `/rest/admin/application-configuration`·`application-version` |
| FTP directory access (`ftp_directory_access.yml`) | low | `/ftp` 경로 |
| Login failure (`login_failure.yml`) | low | `/rest/user/login` 응답 401 |

이름이 *outside a browser*로 끝나는 규칙 셋은 **화면도 스스로 부르는 경로**를 봅니다. 모든 요청에 걸면 방문자마다 경보가 나므로, User-Agent에 `Mozilla/`가 있는 요청(모든 브라우저가 이 글자로 시작합니다)을 빼고 curl·Python 같은 프로그램의 요청만 겁니다. 그래서 놓치는 요청이 둘 있습니다.

- **브라우저의 User-Agent로 꾸민 요청.** 화면이 보낸 요청과 모양이 같아 규칙으로는 가릴 수 없습니다. 도구가 기본값으로 보낸 요청을 찾는 규칙이지, 이 경로의 노출을 막는 방법이 아닙니다. 노출은 서버가 권한을 검사하게 해서 고칩니다.
- **User-Agent가 아예 없는 요청.** Security Analytics는 `not` 조건을 "그 필드가 있고 값이 다르다"로 바꿔 검사하기 때문입니다. 규칙 검사도 같은 방식으로 판정합니다.

쿼리 문자열 규칙 셋은 부분 문자열 일치입니다. 원래 필드(`query`, `body_fields`)는 대소문자를 구분하므로 SQL 인젝션 규칙은 키워드를 소문자와 대문자로 모두 적습니다(sqlmap은 대문자로 씁니다). 여기에 더해 세 규칙은 인제스트 파이프라인이 만든 정규화 사본(`query_norm`, `body_fields_norm`)을 소문자 키워드로 봅니다. 정규화는 `%` 인코딩을 두 번 풀고(뒤에 16진수 두 자리가 없는 `%`는 글자 그대로 둡니다), 소문자로 바꾸고, `/* */` 주석과 이어진 공백을 공백 하나로 바꿉니다. 그래서 `Union Select`처럼 섞어 쓴 구문, 한 번 더 인코딩한 `%2527`·`..%252F`, `UNION/**/SELECT`처럼 주석으로 가른 구문도 걸립니다. `ORDER BY`와 `(SELECT`는 소문자로 쓰면 평범한 검색어와 구별되지 않아 원래 필드에서 대문자만 봅니다. 부분 문자열 일치라서 `union selected`처럼 키워드를 품은 평범한 말에도 걸릴 수 있습니다.

sqlmap 실습 요청 10개 가운데 둘은 일부러 걸리지 않게 둡니다. 첫 요청 `q=apple`은 sqlmap이 비교 기준으로 보내는 평범한 검색어이고, `q=apple'`은 따옴표 하나로 오류를 떠보는 요청인데 `o'connor` 같은 이름과 구별되지 않습니다(예시 이벤트의 `negative`에 있습니다). 경로의 `../`는 프록시가 URL을 정규화하면서 사라지므로 경로 탐색은 쿼리 문자열에서만 찾습니다. 요청 본문은 프록시가 남기는 필드만 봅니다. 공격 구문이 담긴 최상위 JSON 필드는 이름과 상관없이 남지만, 비밀번호 같은 비밀 필드와 중첩된 값에 담긴 공격은 걸리지 않습니다.

규칙 값에는 공백을 쓰지 않고, 그 자리에 아무 한 글자와 맞는 `?`를 씁니다(`union?select`, `Fuzz?Faster?U?Fool`). Security Analytics는 값의 공백을 `_ws_`로 바꿔 저장하는데, `query`·`user_agent` 같은 keyword 필드에서는 이것을 공백으로 되돌리지 않습니다. 그래서 공백이 든 패턴은 탐지기에서 아무 요청에도 걸리지 않습니다(2.19.9에서 확인). 예전 규칙에서는 `UNION SELECT`·`' or '`가 든 요청과 ffuf의 기본 User-Agent가 탐지되지 않았습니다. `?`는 공백 아닌 글자와도 맞으므로, `'?or?`는 `'World`처럼 따옴표 뒤 한 글자 다음에 `or`가 오는 값에도 걸립니다. 규칙 검사(`lab/practice-opensearch/tests/run.sh`)는 공백이 든 규칙 값을 실패로 처리합니다.

규칙은 `lab/practice-opensearch/siem-rules/`의 Sigma YAML 파일입니다(`logsource.category: artex_web`). 파일을 고치거나 추가한 뒤 `./scripts/opensearch-start.sh`를 다시 실행하면 적용됩니다. 스크립트는 지금 탐지기의 규칙을 `data/practice-rules/rules.json`에도 남겨, 조회 전용 계정으로 연결한 ARTEX가 규칙을 읽을 수 있게 합니다. 규칙이 바뀌면 탐지기를 새로 만들고, 새 탐지기는 만들어진 뒤 들어온 로그만 검사합니다. 바뀐 규칙은 Security Analytics에서 고칠 수 없어 새 규칙 문서가 됩니다. 이전 탐지기는 지우지 않고 꺼서 `artex-practice-juice-shop-old-<UTC 시각>`이라는 이름으로 남기며, 그 탐지기가 쓰던 규칙도 그대로 둡니다. 탐지 결과 API는 꺼진 탐지기의 탐지 결과도 돌려주므로 ARTEX의 조사·방어 검증·SIEM 개요에서 바꾸기 전 탐지 결과가 계속 보입니다. 이전 탐지기는 최근 3번 바꾼 것만 남기고, 더 오래된 것은 지웁니다. 지운 탐지기의 탐지 결과는 ARTEX에서 더 이상 조회되지 않습니다(Dashboards의 탐지 패널에는 보존 기간 동안 남습니다). 어느 탐지기도 쓰지 않는 규칙 문서는 그때 함께 지웁니다.

### 탐지기 하나에 규칙 10개까지

탐지기 하나에는 규칙을 10개까지만 담습니다. Security Analytics는 탐지기가 한 번 돌 때 이번 로그에 걸린 규칙을 검색 한 번으로 찾는데, 그 검색에 크기를 정하지 않아 기본값인 10개까지만 돌아옵니다. 그래서 규칙 11개를 담은 탐지기는 1분 안에 11개가 모두 걸리면 **규칙 하나의 탐지 결과를 오류 없이 빠뜨립니다**(2.19.9에서 소스와 실제 요청으로 확인). 규칙이 더 많으면 시작 스크립트가 `artex-practice-juice-shop-2`, `-3`으로 나눠 담으므로, 규칙 파일을 추가할 때 따로 할 일은 없습니다.

직접 만든 탐지기도 마찬가지입니다. 규칙을 많이 담으면 여러 공격이 한꺼번에 올 때 일부 규칙이 빠질 수 있습니다. ARTEX의 SIEM 개요는 이렇게 빠진 요청을 [탐지기가 놓친 요청](OPENSEARCH_SIEM_GUIDE_KO.md#탐지기가-놓친-요청)으로 찾아 알려 줍니다.

### 넣지 않은 규칙: 횟수 세기

횟수·임계치를 세는 집계 규칙(`count() by ... > N`)은 실습 규칙에 넣지 않았습니다. 이 실습 구성에서는(Security Analytics 2.19.7에서 확인) 규칙의 `timeframe`이 탐지기의 검색에 시간 범위로 들어가지 않아, 조건이 한 번 충족되면 탐지기가 1분마다 같은 탐지 결과를 계속 만드는 것을 확인했기 때문입니다. 반복 로그인 실패는 SIEM 대시보드의 **인증** 구역에서 출발지별로 확인합니다.

### ARTEX가 탐지 결과를 읽는 방법

ARTEX는 **탐지 로그 유형**을 입력한 경보 스트림에서 인덱스를 검색하는 대신 이 탐지 결과를 읽습니다. 탐지된 원본 문서 하나가 경보 하나가 되며, 원본 문서의 필드(대상·경로·출발지·실행 UUID·시각)에 `rule_id`, `rule_name`, `matched_rules`, `severity`, `alert_id`, `audit_event_id`, `alert_created_at`, `detection_engine`(`opensearch-security-analytics`)이 더해집니다. 규칙 여러 개에 걸린 문서는 수준이 가장 높은 규칙이 `rule_name`·`severity`가 되고, 걸린 규칙은 모두 `matched_rules`에 적힙니다. 서로 다른 탐지기의 규칙에 걸린 문서는 탐지기마다 경보가 하나씩 됩니다. 조사 화면의 검색식 미리보기에는 `findings` 항목으로 표시됩니다. 앱의 **SIEM 개요**는 규칙별로 세므로, 이런 문서를 걸린 규칙마다 한 건씩 셉니다.

- 스트림의 인덱스·패턴과 데이터셋은 탐지된 원본 문서의 범위를 제한합니다. 별칭이 아니라 실제 인덱스 이름이나 패턴을 입력하세요.
- 직접 집계 규칙을 추가한 경우, 조건이 유지되는 동안 탐지기가 실행될 때마다 같은 문서를 다시 보고합니다. ARTEX는 규칙·문서별로 가장 이른 탐지 결과 하나만 경보로 읽으며, 규칙 이름 대신 `aggregation rule <규칙 ID>`로 표시합니다.
- 원본 문서가 삭제된 탐지 결과가 조회 구간에 있으면 범위를 확인할 수 없으므로 경고와 함께 수집을 불완전으로 표시합니다.
- 연결 계정에는 로그 인덱스 읽기 외에 클러스터 권한 `cluster:admin/opensearch/securityanalytics/findings/get`, `cluster:admin/opensearch/securityanalytics/detector/search`가 필요합니다. 실습의 `artex_reader`에는 스크립트가 부여합니다.

### 규칙 검사

규칙을 적용하기 전에 규칙 검사를 돌립니다. Docker 안에서 고정한 버전의 pySigma(2.0.0)로 규칙을 읽으므로 호스트에 따로 설치할 것이 없습니다. `main`에 푸시할 때와 PR마다 CI(`.github/workflows/ci.yml`의 **실습 탐지 규칙** 단계)도 같은 스크립트를 돌립니다.

```bash
lab/practice-opensearch/tests/run.sh
```

| 검사 | 확인하는 것 |
| --- | --- |
| 형식 | 파일마다 Sigma 규칙이 하나이고 id·제목이 겹치지 않는다. 제목은 `ARTEX practice - `로 시작하고, 수준과 ATT&CK 전술·기법 태그가 하나씩 있다. 대시보드의 ATT&CK 구역이 읽는 값과 같다 |
| 필드 | 규칙이 쓰는 필드가 인덱스 매핑에 있다. 문자열 조건은 keyword 필드에, 숫자 조건은 숫자 필드에 건다. 문자열 값에 공백이 없다 |
| 예시 이벤트 | `lab/practice-opensearch/tests/rule-events/<규칙 파일 이름>.json`의 `positive`는 모두 걸리고 `negative`는 하나도 걸리지 않는다. 이벤트에는 인제스트 파이프라인과 같은 방식으로 정규화 필드를 붙여 본다(`opensearch-setup.py`의 `normalized()`) |
| 실제로 보낼 요청 | 같은 파일의 `live`(규칙마다 실제로 보낼 요청)를 감사 프록시가 남길 이벤트로 바꾸면 그 규칙에 걸리고, `quiet`(실제로 보내도 걸리면 안 되는 요청)는 걸리지 않는다. 조건에 `not`이 있는 규칙에는 `quiet`가 있다 |
| 샘플 데이터 | `scripts/opensearch-setup.py`가 넣는 샘플 요청 가운데 규칙마다 한 건 이상 걸린다 |

- 규칙을 새로 만들면 같은 이름의 예시 이벤트 파일을 함께 만들고, 걸려야 할 요청과 비슷하지만 걸리면 안 되는 요청을 넣습니다. 감사 프록시가 적는 모양(디코딩한 쿼리 문자열, 민감한 값은 `***`)으로 씁니다. SIEM 개요에서 오탐으로 닫은 요청은 [화면에서 이 모양으로 복사합니다](OPENSEARCH_SIEM_GUIDE_KO.md#오탐을-규칙-검사에-넣기).
- 같은 파일의 `live`에는 그 규칙에 걸려야 할 요청을 적습니다(하나 또는 목록, `method`·`path`·`params`·`json`·`user_agent`·`status`, 형식은 `tests/live_rules.py` 머리말). 규칙이 공백 자리에 `?`를 쓰면 `live`는 공백이 든 값을 보내, 탐지기가 그 패턴을 실제로 맞추는지 확인하게 합니다. 정규화 사본에만 걸리는 요청(섞어 쓴 대소문자, 한 번 더 인코딩한 값)도 하나씩 넣어 그 경로를 따로 확인합니다.
- 규칙에 예외(`not`)를 두면 `quiet`에 예외인 요청을 적습니다(모양은 `live`와 같습니다). Security Analytics가 예외를 다르게 해석하면 규칙 검사로는 알 수 없으므로, 스택 통합 시험이 이 요청도 실제로 보내 그 규칙의 탐지 결과가 생기지 않는지 봅니다.
- 샘플 데이터에 걸리는 요청이 없으면 `opensearch-setup.py`의 `sample_events()`에 한 줄을 더합니다. 그래야 처음 설치한 대시보드의 규칙·ATT&CK 패널이 비지 않습니다.
- 비교는 대소문자를 구분합니다. OpenSearch의 keyword 필드가 그렇게 비교하기 때문입니다. 대소문자와 상관없이 보려면 정규화 사본(`query_norm`, `body_fields_norm`)에 소문자 값을 겁니다.
- 스택 통합 시험(`scripts/stack-smoke.sh`, CI의 `stack.yml`)은 실제 OpenSearch에서 규칙 파일이 모두 Security Analytics에 올라갔는지, 대시보드가 쓰는 규칙 검색식이 샘플에서 한 건 이상 걸리는지도 확인합니다. 또 보내기 전에 인제스트 파이프라인이 예시 이벤트의 값으로 만드는 정규화 사본이 규칙 검사의 `normalized()`와 같은지 확인하고, `live` 요청을 감사 프록시로 실제로 보내 요청마다 그 요청이 남긴 로그에 탐지기가 4분 안에 그 규칙의 탐지 결과를 남기는지 봅니다. 이어서 그 스택의 ARTEX 앱에 실습 OpenSearch를 연결하고, 스택 네트워크에 띄운 시험용 Webhook 수신기를 탐지 결과와 사건만 받는 채널로 둔 뒤, 규칙마다 [탐지 결과 알림](OPENSEARCH_SIEM_GUIDE_KO.md#탐지-결과-알림)이 3분 안에 오는지(종류 `siem_detection`, 그 규칙의 상세 추적을 여는 `detail_path`), [공격 연쇄 알림](OPENSEARCH_SIEM_GUIDE_KO.md#사건-알림)이 한 번만 오는지 확인합니다. 이어서 [SIEM 개요](OPENSEARCH_SIEM_GUIDE_KO.md#앱-안의-siem-개요) 화면이 쓰는 조회와 분류를 실제 OpenSearch로 확인합니다. 네 기간의 개요가 경고 없이 규칙을 모두 세는지, 공격 연쇄가 있는 사건이 묶이는지, 사건과 규칙의 상세 추적·내보내기가 그 요청을 찾는지, 사건을 오탐으로 종료하면 묶음까지 닫히고 처리 기록과 규칙마다의 오탐 예시가 나오는지, 기간 보고서에 그 내용이 들어가는지, 자동 보고서를 켜면 지난주와 지난달 보고서가 만들어지는지 봅니다. 계정 여러 개에 로그인을 실패한 뒤 하나로 들어가 [비밀번호 대입 뒤 로그인](OPENSEARCH_SIEM_GUIDE_KO.md#비밀번호-대입-뒤-로그인)이 사건에 붙는지, 탐지기가 켜져 있고 [놓친 요청](OPENSEARCH_SIEM_GUIDE_KO.md#탐지기가-놓친-요청)이 없는지도 봅니다. 그다음 호스트에서 보내는 요청의 출발지(도커 게이트웨이)를 [실습 프록시 차단](OPENSEARCH_SIEM_GUIDE_KO.md#실습-프록시-차단)으로 1시간 막도록 승인해, 프록시가 적용했다고 알리는지, 요청이 `403`으로 막히는지, 막힌 요청이 로그에 차단으로 남아 앱이 그 뒤 요청이 모두 막혔다고 보는지, 해제하면 다시 통하는지 확인합니다. 이 시험은 CI가 따로 띄운 스택에서만 돌고, 쓰던 설치의 연결·채널·차단은 건드리지 않습니다. 위 검사는 pySigma로 판정하므로, Security Analytics가 규칙을 다르게 해석해 실제로는 걸리지 않는 경우(공백이 든 패턴처럼)는 이 시험에서만 드러납니다.
- 쓰던 설치에서 같은 확인을 손으로 하려면 다음을 실행합니다. `live`와 `quiet` 요청을 모두 보내므로 실습 로그에 26건, 탐지 결과에 21건쯤 더해집니다.

  ```bash
  python3 -I lab/practice-opensearch/tests/live_rules.py --secrets .local-runtime/practice-opensearch
  ```

## SIEM으로 쓰기: 진단 실행 검증과 규칙 평가

감사 로그 스트림과 경보 스트림이 모두 있는 OpenSearch 연결은 Splunk 연결과 같은 자리에서 쓸 수 있습니다.

- **진단 실행 검증**: 취약점 상세의 방어 검증은 이 연결을 근거 연결로 미리 골라 둡니다. ARTEX가 재진단 요청에 실행 UUID 헤더(`X-ARTEX-Verification-ID`)를 붙이고, 수집할 때 검증 ID 필드가 그 UUID인 감사 로그·경보와 그 문서에 대한 탐지 결과만 근거로 삼습니다. 감사 로그의 `action` 값으로 차단 여부를, 경보·탐지 결과 유무로 탐지 여부를 판정합니다.
- 탐지기는 1분 주기로 실행되므로 탐지 결과가 늦게 생깁니다. 마지막 감사 로그 뒤 2분이 지나지 않았는데 경보가 없으면 ARTEX는 미탐으로 판정하지 않고 "Security Analytics 탐지기가 아직 이 실행의 로그를 평가하지 않았을 수 있습니다" 경고와 함께 보류합니다. ARTEX가 진단 종료 3분 뒤 자동으로 조회하므로 보통은 기다리면 됩니다.
- **폐루프 규칙 평가**: 실행 UUID와 조사 범위로 감사 로그를 OpenSearch에서 읽어 온 뒤, 기준 규칙과 후보 규칙을 ARTEX가 직접 평가합니다(엔진 `opensearch-local-exact-contains-v1`). OpenSearch에 규칙을 배포하거나 탐지기를 바꾸지 않으며, 규칙 일치는 실제 경보 발생과 별개의 결과로 기록됩니다.
- ARTEX는 OpenSearch에 아무것도 쓰지 않습니다. 탐지기·규칙 변경은 스크립트나 Dashboards의 Security Analytics 화면에서 합니다.

## Dashboards로 보기

브라우저에서 `http://127.0.0.1:5602`를 열고 `admin`으로 로그인합니다. 비밀번호는 다음 명령으로 확인합니다.

```bash
sed -n 's/^PRACTICE_OS_ADMIN_PASSWORD=//p' .local-runtime/practice-opensearch/compose.env
```

**Dashboards → ARTEX 실습 SIEM 개요**(`http://127.0.0.1:5602/app/dashboards#/view/artex-siem-overview`)는 요청 로그와 탐지 결과를 한 화면에 모읍니다. 기본 기간은 최근 24시간이며 1분마다 새로 고칩니다. 오른쪽 위에서 기간을 바꾸면 모든 패널에 적용됩니다.

| 구역 | 패널 |
| --- | --- |
| 요약 | 전체 요청 · 의심 요청(규칙 조건 일치) · 오류 응답(4xx·5xx) · 출발지 IP 수 · 진단 실행 수 · 프록시 경보. 의심 요청·오류·경보 수치는 0이면 초록, 1건 이상 노랑, 20건 이상 빨강 |
| 탐지 | 탐지기가 실제로 남긴 탐지 결과의 추이(수준별)·규칙별·수준별 분포, 같은 규칙의 검색식을 로그에 적용한 시간대별·규칙별 요청 수 |
| MITRE ATT&CK | 규칙의 ATT&CK 태그로 조건 일치 요청을 나눈 전술별 추이, 전술·기법별 요청 수 |
| 트래픽 | 시간대별 요청(응답 상태), 상태 코드·메서드 분포, 경로별 요청 히트맵, 요청 경로 상위(요청 수·출발지 IP 수·마지막 요청) |
| 출발지·클라이언트 | 출발지 IP 상위(요청 수·경로 수·마지막 요청), 출발지 IP별 요청 추이, User-Agent 상위 |
| 지역·출처 | 출발지 국가 수, 출발지 국가 상위, 국가별 요청 추이, 국가·출발지 표, 국가별 로그인 실패(401). 샘플 데이터(`practice-sample-web`)만 채웁니다 |
| 인증 | 로그인 시도 결과 추이(성공·실패), 로그인 실패 출발지 상위(실패 수·첫 실패·마지막 실패) |
| ARTEX 진단 실행 | 진단 요청과 그 밖의 요청 추이, 실행 UUID별 요청 수·경로 수·첫 요청·마지막 요청 |
| 최근 이벤트 | 최근 의심 요청, 최근 프록시 경보, 최근 오류 응답 목록 |

- **탐지 결과** 패널은 탐지기의 탐지 결과 인덱스(`.opensearch-sap-artex_web-findings*`)를 직접 읽습니다. 규칙을 바꿔 탐지기를 새로 만들기 전의 탐지 결과도 함께 보입니다. 한 번에 최근 5,000건까지 읽습니다.
- **규칙 조건 일치** 패널은 탐지기가 컴파일한 규칙 검색식을 가져와 로그에 적용한 값입니다. 탐지기를 만들기 전에 쌓인 로그도 세므로 탐지 결과 수와 다를 수 있습니다. 규칙을 바꾸고 시작 스크립트를 다시 실행하면 검색식도 함께 갱신됩니다.
- `source_ip`·`user_agent` 패널은 이 필드를 기록하기 시작한 뒤의 요청부터 채워집니다.
- **지역·출처** 구역은 공개 IP와 위치(`geo.*`)를 넣은 샘플 데이터로만 채워집니다. 실제 실습 트래픽은 Docker 내부 주소에서 오므로 위치가 없습니다.
- 대시보드는 시작 스크립트를 실행할 때마다 덮어씁니다. 화면에서 고친 내용을 남기려면 다른 이름으로 저장하세요.

ARTEX에서도 **Defensive → SIEM 개요**로 같은 연결의 로그와 탐지 결과를 볼 수 있습니다. 이상 징후, 사건, 출발지별 위험도, 탐지 분류, ATT&CK 커버리지, 기간 보고서는 앱에만 있습니다. Dashboards 로그인이 필요 없고 원격 접속 기기에서도 보입니다. 규칙 조건 일치·지역·출처 패널은 Dashboards에만 있습니다. 자세한 내용은 [앱 안의 SIEM 개요](OPENSEARCH_SIEM_GUIDE_KO.md#앱-안의-siem-개요)를 보세요.

**Discover**에서 인덱스 패턴 `practice-juice-shop-*`(감사 프록시 실제 로그) 또는 `practice-sample-web`(샘플)을 고릅니다. 예를 들어 `event.dataset:juice_shop.alert`로 경보만, `path:/ftp*`로 `/ftp` 요청만 볼 수 있습니다. 실습에서는 테넌트 선택 없이 바로 쓰도록 멀티 테넌시를 껐습니다.

## 정지·초기화

시연에 쓸 데이터를 넣고 되돌리는 순서는 [시연 데이터 준비와 초기화](DEMO_DATA_KO.md)에 따로 정리했습니다.

- 실습 환경은 앱과 같은 compose 스택의 서비스입니다. `./scripts/local-start.sh`와 `./scripts/local-stop.sh`가 함께 띄우고 멈추며, `./scripts/local-status.sh`의 컨테이너 목록에 함께 보입니다.
- OpenSearch만 끄기(데이터 유지):

  ```bash
  ./scripts/opensearch-stop.sh
  ```

  끈 뒤로는 `local-start.sh`가 OpenSearch를 띄우지 않습니다. 다시 켜려면 `./scripts/opensearch-start.sh`를 실행합니다.

- 초기화: OpenSearch 데이터, 수집 위치 기록, `.local-runtime/practice-opensearch/`의 비밀번호·인증서·연결 정보 파일을 지웁니다. 되돌릴 수 없습니다. 다시 켜면 비밀번호와 인증서를 새로 만들므로, **로그 연결**에 저장한 연결의 비밀번호와 인증서 SHA-256 지문을 새 `connection.txt`의 값으로 고쳐야 합니다.

  ```bash
  ./scripts/opensearch-stop.sh --delete-data
  ```

## 주의

- 스크립트 이름이 `practice-opensearch-start.sh`·`practice-opensearch-stop.sh`에서 `opensearch-start.sh`·`opensearch-stop.sh`로 바뀌었습니다. 예전 이름으로 실행해도 새 스크립트로 넘어갑니다. 비밀값 폴더(`.local-runtime/practice-opensearch/`), 볼륨, 주소(`practice-opensearch`), 인덱스 이름은 쓰던 데이터와 저장된 연결이 가리키고 있어 그대로입니다.

- 인증서는 이 기기에서 만든 사설 인증서입니다. 공인 인증 기관이 서명한 것이 아니므로 ARTEX 연결에는 인증서 SHA-256 지문 고정이 필요합니다. Dashboards와 수집기는 이 기기의 루트 CA로 노드 인증서의 서명과 이름을 검증합니다.
- 계정은 `admin`, `kibanaserver`, `artex_reader`, `practice_writer` 네 개뿐이고 비밀번호는 모두 이 기기에서 만든 값입니다. 계정 설정을 제한 없이 바꾸는 관리용 클라이언트 인증서의 키는 호스트의 `.local-runtime/practice-opensearch/tls/`에만 있고 컨테이너에는 넣지 않습니다.
- 노드는 `127.0.0.1`에만 열려 있습니다. 실습용 구성이므로 다른 곳에 열거나 운영에 쓰지 마세요.
- 인증서를 다시 만들려면 `ARTEX_PRACTICE_OS_RENEW_CERT=1 ./scripts/opensearch-start.sh`를 실행합니다. 인증서가 바뀌면 지문도 바뀌므로, **Defensive → 로그 연결**에서 연결을 열어 **인증서 SHA-256 지문**을 새 값(`connection.txt`)으로 고쳐 저장해야 다시 연결됩니다. 인증서는 10년 동안 유효하고, 끝나기 30일 전부터 `./scripts/local-status.sh`가 알립니다.
- 예전 버전에서 만든 노드·관리 인증서에는 키 식별자(SKI·AKI)가 없습니다. OpenSearch·Dashboards·로그 수집기·ARTEX 앱은 그대로 쓸 수 있지만, Python 3.13 이상의 기본 TLS 검사(`ssl.create_default_context()`, 예: `scripts/stack-smoke.sh`)는 이런 인증서를 거부합니다. 그런 도구를 이 설치에 쓰려면 위 명령으로 인증서를 새로 만들고 지문을 고칩니다.
- **데모 인증서로 쓰던 설치에서 올라온 경우**: 예전에는 OpenSearch 이미지의 데모 인증서와 데모 계정(`kibanaro`, `logstash`, `readall`, `snapshotrestore`, `anomalyadmin`, 비밀번호는 계정 이름과 같음)을 그대로 썼습니다. 데모 인증서는 개인 키가 공개되어 있어, 포트에 닿기만 하면 누구나 최고 관리자가 될 수 있습니다. 새 버전의 `./scripts/local-start.sh`는 이런 설치의 OpenSearch를 건드리지 않고 알리기만 합니다. `./scripts/opensearch-start.sh`를 한 번 실행하면 데이터는 그대로 두고 인증서를 바꾸며 데모 계정을 지웁니다. 그다음 위와 같이 로그 연결의 지문을 고칩니다.
- `artex_reader`는 `practice-*` 인덱스와 Security Analytics 탐지 결과만 읽을 수 있습니다. **인덱스 찾기**를 위해 모든 인덱스의 이름 조회만 허용했으므로 목록에 `security-auditlog-*` 같은 이름이 보일 수 있지만 내용은 읽을 수 없습니다.
- 탐지 규칙은 실습용 예시입니다. OpenSearch 탐지기 경보(Alerting)에는 알림 채널을 연결하지 않았습니다. 탐지 결과를 메신저로 받으려면 ARTEX의 **시스템 → 알림 발송**에서 채널의 **SIEM 탐지 결과도 발송**을 켭니다([탐지 결과 알림](OPENSEARCH_SIEM_GUIDE_KO.md#탐지-결과-알림)).
- 샘플 이벤트는 기능 확인용이며 실제 공격 기록이 아닙니다. 조사 결과에서도 `sample: true`와 `practice.sample.*` 데이터셋으로 구분됩니다.
- 비밀번호와 인증서 파일은 `.local-runtime/practice-opensearch/`에만 있으며 저장소에 커밋하지 않습니다.
