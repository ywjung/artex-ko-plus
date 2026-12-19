# OpenSearch 로그 연결 실습

로컬 OpenSearch 단일 노드를 띄워 **Defensive → 로그 연결**의 OpenSearch 연결과 조사(investigation) 로그 검색을 실제 엔진으로 시험합니다. 운영용 구성이 아니라 실습용입니다.

## 구성

| 구성 요소 | 주소 | 역할 |
| --- | --- | --- |
| `practice-opensearch` | ARTEX 앱: `https://practice-opensearch:9200`<br>호스트: `https://127.0.0.1:9201` | OpenSearch 2.19.7 단일 노드. 보안 플러그인(TLS·인증)을 켠 상태 |
| `practice-log-shipper` | (내부) | Fluent Bit. 감사 프록시의 Juice Shop 요청 로그를 `practice-juice-shop-YYYY.MM.dd`로 보냄 |
| `practice-dashboards` | `http://127.0.0.1:5602` | OpenSearch Dashboards 2.19.7. 쌓인 로그를 Discover에서 직접 확인 |
| `practice-sample-web` 인덱스 | (내부) | 바로 시험할 수 있는 샘플 요청·경보 25건. 모두 `sample: true` |

호스트 포트가 9200·5601이 아니라 9201·5602인 이유는 다른 실습 스택이 9200·5601을 쓸 수 있기 때문입니다.

## 시작

ARTEX 앱(`./scripts/local-start.sh`)이 실행 중인 상태에서 다음을 실행합니다.

```bash
./scripts/practice-opensearch-start.sh
```

스크립트가 하는 일은 다음과 같습니다. 여러 번 실행해도 안전합니다.

- 관리자·조회·수집기 비밀번호를 만들어 `.local-runtime/practice-opensearch/`에 보관합니다. 이미 있으면 그대로 씁니다.
- OpenSearch를 띄우고 조회 전용 계정 `artex_reader`, 수집기 계정 `practice_writer`, 인덱스 템플릿과 인제스트 파이프라인을 적용합니다.
- 샘플 인덱스를 현재 시각 기준으로 다시 만듭니다.
- Dashboards 서버 계정(`kibanaserver`)의 비밀번호를 데모 기본값에서 생성한 값으로 바꾸고 Dashboards를 띄웁니다. 인덱스 패턴 `practice-juice-shop-*`(기본)과 `practice-sample-web`을 만듭니다.
- ARTEX 앱 컨테이너를 OpenSearch 네트워크에 연결하고, 앱 안에서 접속되는지 확인합니다.
- 마지막에 ARTEX에 입력할 연결 정보를 출력하고 `.local-runtime/practice-opensearch/connection.txt`에도 저장합니다.

이미지가 없으면 처음 한 번 `opensearchproject/opensearch:2.19.7`(약 2 GB), `opensearchproject/opensearch-dashboards:2.19.7`(약 2.4 GB), `fluent/fluent-bit:4.2.3`(약 170 MB)을 받습니다.

## ARTEX에 연결 등록

**Defensive → 로그 연결 → 새 연결**에서 다음과 같이 입력합니다.

| 항목 | 값 |
| --- | --- |
| 연결 종류 | OpenSearch |
| OpenSearch API 주소 | `https://practice-opensearch:9200` |
| 인증서 SHA-256 | 스크립트가 출력한 값 (`connection.txt`) |
| 계정 / 비밀번호 | `artex_reader` / `cat .local-runtime/practice-opensearch/reader.password` 출력값 |
| 시각 필드 · 데이터셋 필드 | 기본값 `@timestamp` · `event.dataset` |

로그 스트림은 다음 네 개를 등록합니다.

| 인덱스·패턴 | 데이터셋 | 종류 | 내용 |
| --- | --- | --- | --- |
| `practice-sample-web` | `practice.sample.audit` | 감사 | 샘플 요청 |
| `practice-sample-web` | `practice.sample.alert` | 경보 | 샘플 `/ftp` 경보 |
| `practice-juice-shop-*` | `juice_shop.audit` | 감사 | 감사 프록시 실제 요청 로그 |
| `practice-juice-shop-*` | `juice_shop.alert` | 경보 | 감사 프록시 실제 `/ftp` 경보 |

저장한 뒤 **연결 테스트**, **인덱스 찾기**, 각 스트림의 **스트림 확인**을 눌러 봅니다. 실제 로그를 아직 쌓지 않았다면 `practice-juice-shop-*` 스트림은 "일치하는 인덱스가 없습니다"로 나옵니다. 이는 정상입니다.

## 조사로 확인

**Defensive → 조사**에서 **로그 연결 직접 조회 (Splunk·OpenSearch)**를 고르고 위 연결을 선택합니다.

- 대상 `juice-shop:3000`, 경로 범위 `/ftp`, 기간은 최근 3시간으로 지정합니다.
- **로그 연결 조회 조건 미리보기**에서 실제로 실행될 OpenSearch 검색식(JSON)을 확인한 뒤 **연결 로그 근거 조회·저장**을 누릅니다.
- 샘플만 있다면 `/ftp` 요청 6건과 경보 6건이 근거로 저장됩니다. `/ftp` 밖의 요청은 경로 범위로 제외됩니다.
- 샘플 시각은 스크립트를 실행한 때를 기준으로 최근 2시간 안에 흩어져 있습니다. 시간이 꽤 지났다면 `./scripts/practice-opensearch-start.sh`를 다시 실행해 샘플을 새로 만들거나 조사 기간을 넓히세요.

필드 매핑은 기본값(`id`, `target`, `path`, `source_ip`, `user`, `session`, `action`, `status`, `event_kind`, `artex_verification_id`)과 실습 로그 필드가 같아 바꿀 필요가 없습니다.

## 실제 Juice Shop 로그 쌓기

```bash
./scripts/practice-logs-start.sh
```

ARTEX → 감사 프록시 → Juice Shop 경로로 바뀝니다. 이후 ARTEX의 진단·방어 검증 요청이 `evidence-local/juice-shop-defense/logs`에 기록되고, 수집기가 몇 초 안에 `practice-juice-shop-YYYY.MM.dd`로 보냅니다. 인제스트 파이프라인이 `@timestamp`, `target`(`juice-shop:3000`), `event.dataset`(`juice_shop.audit`·`juice_shop.alert`)을 채웁니다. 프록시가 매긴 이벤트 `id`를 문서 ID로 쓰므로 다시 읽어도 중복되지 않습니다.

## Dashboards로 보기

브라우저에서 `http://127.0.0.1:5602`를 열고 `admin`으로 로그인합니다. 비밀번호는 다음 명령으로 확인합니다.

```bash
sed -n 's/^PRACTICE_OS_ADMIN_PASSWORD=//p' .local-runtime/practice-opensearch/compose.env
```

**Discover**에서 인덱스 패턴 `practice-juice-shop-*`(감사 프록시 실제 로그) 또는 `practice-sample-web`(샘플)을 고릅니다. 예를 들어 `event.dataset:juice_shop.alert`로 경보만, `path:/ftp*`로 `/ftp` 요청만 볼 수 있습니다. 실습에서는 테넌트 선택 없이 바로 쓰도록 멀티 테넌시를 껐습니다.

## 다시 연결·정지·초기화

- `./scripts/local-start.sh`로 앱 컨테이너가 다시 만들어지면 네트워크 연결이 풀립니다. `./scripts/practice-opensearch-start.sh`를 다시 실행하세요. Juice Shop 연결은 `./scripts/practice-start.sh`로 다시 잡습니다.
- 정지(데이터 유지):

  ```bash
  docker compose --env-file .local-runtime/practice-opensearch/compose.env -f docker-compose.practice-opensearch.yml down
  ```

- 초기화: 위 명령 끝에 `-v`를 붙이면 OpenSearch 데이터와 수집 위치 기록이 지워집니다. 이때 `.local-runtime/practice-opensearch/`의 비밀번호 파일은 남아 다음 시작에 그대로 쓰입니다.

## 주의

- 데모 인증서를 쓰므로 ARTEX 연결에는 인증서 SHA-256 고정이 필요합니다. Dashboards는 데모 루트 CA로 노드 인증서를 검증합니다(호스트 이름은 검증하지 않음). 수집기는 같은 Docker 네트워크 안에서만 통신하며 인증서 검증을 끕니다.
- 데모 보안 설정의 다른 기본 계정(`kibanaro`, `logstash`, `readall`, `snapshotrestore`, `anomalyadmin`)은 데모 기본 비밀번호 그대로입니다. 노드는 `127.0.0.1`에만 열려 있으며, 이 구성을 다른 곳에 열거나 운영에 쓰지 마세요.
- `artex_reader`는 `practice-*` 인덱스만 읽을 수 있습니다. **인덱스 찾기**를 위해 모든 인덱스의 이름 조회만 허용했으므로 목록에 `security-auditlog-*` 같은 이름이 보일 수 있지만 내용은 읽을 수 없습니다.
- 샘플 이벤트는 기능 확인용이며 실제 공격 기록이 아닙니다. 조사 결과에서도 `sample: true`와 `practice.sample.*` 데이터셋으로 구분됩니다.
- 비밀번호와 인증서 파일은 `.local-runtime/practice-opensearch/`에만 있으며 저장소에 커밋하지 않습니다.
