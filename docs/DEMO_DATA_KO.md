# 시연 데이터 준비와 초기화

시연이나 교육에서 보여 줄 데이터를 만들어 넣고, 끝난 뒤 원래대로 되돌리는 방법입니다. 명령은 모두 설치 폴더에서 실행합니다.

> **쉽게 말하면** 시연 전날 데이터를 채워 저장해 두고, 시연 직전에 시각만 새로 맞춘 뒤, 끝나면 필요한 만큼 지웁니다. 데이터는 네 가지입니다. 만들어 둔 로그(샘플 로그), 실습 대상에 실제로 보내는 공격 요청(공격 트래픽), 직접 쓴 이벤트, 실제 진단 결과입니다. 화면마다 필요한 것이 달라서, 무엇을 보여 줄지부터 정합니다.

처음이라면 [시연 순서](#시연-순서)만 따라 해도 됩니다. 지우는 방법만 필요하면 [초기화](#초기화)로 가세요.

## 무엇을 보여 줄지 정하기

보여 줄 화면에 따라 넣는 데이터가 다릅니다.

SIEM 개요는 여러 곳의 로그를 모아 공격 흔적을 보여 주는 앱 화면이고, OpenSearch Dashboards는 로그 저장소에 딸린 별도 화면입니다.

| 보여 줄 화면 | 넣을 데이터 | 방법 |
| --- | --- | --- |
| OpenSearch Dashboards(공격 지역, 규칙 조건 일치) | 샘플 로그 56건 | [샘플 로그 넣기](#샘플-로그-넣기) |
| 앱의 **SIEM 개요**(이상 징후, 사건, 탐지, 차단) | 여러 출발지에서 온 공격 요청 약 200건 | [공격 트래픽 만들기](#공격-트래픽-만들기) |
| 특정 시나리오(원하는 시각, 지역, 공격) | 직접 만든 이벤트 | [내 시나리오 넣기](#내-시나리오-넣기) |
| 앱의 **SIEM 개요**에서 다른 웹 서버의 로그 검사 | 가지고 있는 nginx·Apache 등의 접속 로그 파일 | [다른 웹 서버의 로그도 검사하기](OPENSEARCH_SIEM_GUIDE_KO.md#다른-웹-서버의-로그도-검사하기) |
| 앱의 작업, 취약점, 보고서 | 실습 대상을 실제로 진단한 결과 | [진단 결과 준비하기](#진단-결과-준비하기) |
| 백엔드 없이 화면 모양만 | 화면에 내장된 목업 데이터 | [목업 화면 띄우기](#목업-화면-띄우기) |

> 자동으로 등록된 **실습 OpenSearch** 연결에는 샘플 로그가 들어 있지 않습니다. 샘플 로그만 넣으면 앱의 SIEM 개요는 비어 보입니다. SIEM 개요를 시연하려면 공격 트래픽을 만드세요.

## 시연 순서

### 전날까지

1. 스택(앱과 함께 뜨는 컨테이너 묶음)과 OpenSearch를 띄웁니다. 이미지를 받거나 빌드할 수 있으므로 시연 당일에 처음 실행하지 마세요. 첫 줄의 `ARTEX_PRACTICE_TRUSTED_PROXIES=gateway`는 요청의 출발지를 여러 곳으로 나타내는 데 필요합니다.

   ```bash
   ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh
   ./scripts/opensearch-start.sh
   ```

2. 작업과 취약점도 보여 준다면 [진단 결과 준비하기](#진단-결과-준비하기)대로 진단을 끝내 둡니다.
3. 이 상태를 저장합니다. 연습한 뒤 [저장한 시점으로 되돌릴](#저장한-시점으로-되돌리기) 수 있습니다. 백업하는 동안 OpenSearch가 1분쯤 멈춥니다.

   ```bash
   ./scripts/local-backup.sh backups/demo --with-opensearch
   ```

### 시연 직전

1. 스택이 정상인지 봅니다. `!`가 붙은 줄이 있으면 먼저 해결합니다.

   ```bash
   ./scripts/local-status.sh
   ```

2. 샘플 로그의 시각을 지금 기준으로 맞춥니다.

   ```bash
   ./scripts/opensearch-start.sh
   ```

3. 공격 트래픽을 보냅니다. 화면에 나타나기까지 1–2분 걸리므로 시작하기 몇 분 전에 보내세요.

   ```bash
   python3 -I scripts/practice-traffic.py --minutes 0 --seed 7
   ```

4. **Defensive → SIEM 개요**에서 연결을 고르고 기간을 **1시간**으로 둡니다. 그러면 한 시간보다 오래된 연습 기록이 화면에서 빠집니다.

### 시연 중

| 순서 | 화면 | 보여 줄 것 |
| --- | --- | --- |
| 1 | Dashboards → **지역·출처** | 샘플 로그로 채워진 국가별 접근 |
| 2 | 앱 → **SIEM 개요** | 인증 실패 반복, 경로 탐색, 공격 도구 사용 같은 이상 징후와 사건 |
| 3 | SIEM 개요 → **출발지별 위험도** | 위험한 출발지에서 **차단**을 누르고 승인 |
| 4 | 터미널 | 같은 `--seed 7`로 트래픽을 한 번 더 보냄 |
| 5 | SIEM 개요 → **실습 프록시 차단** | 막은 출발지의 요청이 차단으로 남음(**차단 확인 N건**) |

`--seed`가 같으면 출발지 주소도 같습니다. 그래서 차단한 출발지에서 다시 공격하는 장면을 보여 줄 수 있습니다. 어떤 주소가 어떤 역할인지는 요청을 보내지 않고 미리 볼 수 있습니다.

```bash
python3 -I scripts/practice-traffic.py --dry-run --seed 7
```

Dashboards는 `http://127.0.0.1:5602`에서 `admin`으로 로그인합니다. 아래 명령이 비밀번호를 화면에 출력하므로, 화면을 공유하기 전에 로그인해 두세요.

```bash
sed -n 's/^PRACTICE_OS_ADMIN_PASSWORD=//p' .local-runtime/practice-opensearch/compose.env
```

### 끝난 뒤

1. SIEM 개요의 **실습 프록시 차단**에서 승인한 차단을 **해제**합니다.
2. 감사 프록시를 기본 설정으로 돌립니다. 켜 둔 동안에는 이 기기의 어떤 프로그램이든 출발지 주소를 꾸밀 수 있습니다.

   ```bash
   ./scripts/local-start.sh
   ```

3. 필요한 만큼 [초기화](#초기화)합니다.

## 데이터 만들어 넣기

### 샘플 로그 넣기

실제 요청 없이, 미리 짜 둔 로그를 저장소에 바로 넣습니다.

```bash
./scripts/opensearch-start.sh
```

- 인덱스(로그를 담아 두는 저장 칸) `practice-sample-web`을 지우고 요청 44건과 경보 8건을 새로 넣습니다. 비밀번호와 실제 로그는 그대로입니다.
- 시각은 실행한 때를 기준으로 최근 3시간 안에 흩어집니다.
- 8개국의 정상 방문, 로그인 무차별 대입(비밀번호를 계속 바꿔 넣는 공격), 공격 도구 sqlmap과 Nuclei의 요청, `/ftp` 열람이 들어 있습니다.
- 모든 문서에 `sample: true`가 붙어 실제 로그와 구분됩니다.

앱에서도 샘플을 보려면 **Defensive → 로그 연결**에서 연결을 고쳐 `practice-sample-web` 스트림 두 개를 더합니다. 넣을 값은 [ARTEX에 연결 등록](OPENSEARCH_PRACTICE_KO.md#artex에-연결-등록)의 표에 있습니다.

### 공격 트래픽 만들기

실습 대상(Juice Shop)에 실제 요청을 보냅니다. 요청을 기록하는 감사 프록시, 로그를 모으는 OpenSearch, 공격을 골라내는 탐지 규칙까지 전체 경로를 거칩니다. 그래서 탐지 결과와 사건까지 보여 줄 수 있습니다.

```bash
python3 -I scripts/practice-traffic.py --minutes 0 --seed 7
```

| 옵션 | 뜻 |
| --- | --- |
| `--minutes 0` | 한꺼번에 보냅니다. 빼면 3분에 걸쳐 보내므로 화면이 차오르는 모습을 보여 줄 때 좋습니다 |
| `--seed 7` | 실행할 때마다 같은 출발지를 씁니다. 빼면 새로 고릅니다 |
| `--visitors 30` | 평범한 방문자 수를 늘립니다(기본 10) |
| `--dry-run` | 보내지 않고 계획만 보여 줍니다 |

종료 코드 3으로 끝나면 대개 프록시가 출발지 헤더(요청에 적힌 출발지 주소)를 믿지 않는 상태입니다. `ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh`를 먼저 실행하세요. 역할별 요청 내용은 [여러 출발지 트래픽 만들기](OPENSEARCH_PRACTICE_KO.md#여러-출발지-트래픽-만들기)에 있습니다.

### 내 시나리오 넣기

원하는 시각, 지역, 공격 순서로 이벤트(로그 한 건)를 만들어 샘플 인덱스에 더합니다. 아래 예시는 도쿄의 한 출발지가 로그인을 10번 틀린 뒤 성공하고, 계정 정보를 빼내려 한 상황입니다.

1. 이벤트 파일을 만듭니다. `IP`, `GEO`, `PLAN`을 시나리오에 맞게 고치세요. IP는 실제 호스트를 가리키지 않는 문서용 대역(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)에서 고릅니다.

   ```bash
   python3 -I - > .local-runtime/demo-events.ndjson <<'EOF'
   import json, uuid
   from datetime import datetime, timedelta, timezone

   IP, USER_AGENT = "203.0.113.50", "sqlmap/1.8#stable (https://sqlmap.org)"
   GEO = {"country_iso": "JP", "country_name": "일본", "city": "Tokyo",
          "location": {"lat": 35.6762, "lon": 139.6503}}
   # (몇 분 전, 메서드, 경로, 쿼리, 상태 코드, 계정)
   PLAN = [(30 - i, "POST", "/rest/user/login", "", 401, "") for i in range(10)]
   PLAN += [
       (18, "POST", "/rest/user/login", "", 200, "admin@juice-sh.op"),
       (15, "GET", "/rest/products/search", "q=')) UNION SELECT id,email,password FROM Users--", 200, "admin@juice-sh.op"),
       (12, "GET", "/ftp/coupons_2013.md.bak", "", 403, "admin@juice-sh.op"),
   ]
   now = datetime.now(timezone.utc)
   for minutes, method, path, query, status, user in PLAN:
       event = {
           "id": str(uuid.uuid4()), "timestamp": (now - timedelta(minutes=minutes)).isoformat(timespec="milliseconds"),
           "event_kind": "audit", "event": {"dataset": "practice.sample.audit"}, "sample": True,
           "method": method, "path": path, "status": status, "action": "allowed", "source_ip": IP,
           "user": user, "session": "s-demo", "user_agent": USER_AGENT, "target": "juice-shop:3000", "geo": GEO,
       }
       if query:
           event["query"] = query
       print(json.dumps({"index": {"_id": event["id"]}}))
       print(json.dumps(event, ensure_ascii=False))
   EOF
   ```

2. OpenSearch에 넣습니다. `적재 13 건, 오류 False`가 나오면 성공입니다. `.env.local`에서 `ARTEX_PRACTICE_OS_PORT`를 바꿨다면 `9201`을 그 값으로 고치세요.

   ```bash
   sed -n 's/^PRACTICE_OS_ADMIN_PASSWORD=\(.*\)/user = "admin:\1"/p' .local-runtime/practice-opensearch/compose.env |
     curl --config - --silent --show-error --cacert .local-runtime/practice-opensearch/tls/root-ca.pem \
       -H 'Content-Type: application/x-ndjson' --data-binary @.local-runtime/demo-events.ndjson \
       "https://127.0.0.1:9201/practice-sample-web/_bulk?refresh=true" |
     python3 -I -c 'import json, sys; r = json.load(sys.stdin); print("적재", len(r["items"]), "건, 오류", r["errors"])'
   ```

3. Dashboards의 **Discover**에서 인덱스 패턴 `practice-sample-web`을 고르고 `source_ip:"203.0.113.50"`으로 확인합니다.

알아 둘 점:

- **초기화하면 사라집니다.** `./scripts/opensearch-start.sh`는 샘플 인덱스를 새로 만들므로 직접 넣은 이벤트도 지워집니다. 샘플을 갱신한 **뒤에** 넣으세요.
- **탐지 결과와 앱 알림은 생기지 않습니다.** 탐지기는 실습 대상의 요청 로그와 `evidence-local/web-logs`에 넣은 웹 서버 로그만 검사합니다. 탐지까지 보여 주려면 [공격 트래픽](#공격-트래픽-만들기)을 쓰세요.
- **늘 쓰는 시나리오라면** `scripts/opensearch-setup.py`의 `sample_events()`에 있는 `plan` 목록에 한 줄씩 더합니다. 그러면 `opensearch-start.sh`를 실행할 때마다 함께 들어갑니다. 다만 소스를 고치는 것이라, 나중에 `local-update.sh`가 겹치는 변경 때문에 멈출 수 있습니다.

### 진단 결과 준비하기

앱의 작업, 취약점, 보고서에는 자동으로 넣는 샘플이 없습니다. 실습 대상을 실제로 진단해 만듭니다.

1. [처음 시작하기](GETTING_STARTED_KO.md#4-첫-작업-만들기)대로 `http://juice-shop:3000`을 대상으로 작업을 만들고 끝날 때까지 둡니다. 모델에 따라 결과와 걸리는 시간이 다르므로 시연 중에 처음부터 돌리지 마세요.
2. 결과가 마음에 들면 `./scripts/local-backup.sh backups/demo --with-opensearch`로 저장합니다.

### 목업 화면 띄우기

서버(백엔드), DB, 모델 없이 화면만 띄웁니다. 데이터는 `web/src/lib/mock/`에 들어 있는 가상 기업(Acme Corp)의 진단 기록입니다. Node.js가 필요하고, 처음 한 번은 `web` 폴더에서 `npm ci`를 실행해 둡니다.

```bash
cd web && NEXT_PUBLIC_MOCK=1 npm run dev -- -H 127.0.0.1 -p 3999
```

`http://127.0.0.1:3999`를 엽니다. 화면에서 바꾼 내용은 브라우저를 새로 고치면 처음으로 돌아갑니다. 끝내려면 `Ctrl+C`를 누르고, Next.js가 만든 `web/AGENTS.md`가 있으면 지웁니다.

| 상태 | 화면 |
| --- | --- |
| 데이터가 나옴 | 통합 현황, 진단 현황, 작업, 취약점, 공격·방어 검증, 자산, 트래픽, 대화, 도구 실행, LLM 기록, 에이전트, 스킬, 도구 |
| 비어 있음 | SIEM 개요, 자율 헌팅, 접속 기록, 알림 발송 |

목업에는 로그 연결이 없어 다음은 보여 줄 수 없습니다.

- 공격·방어 검증에는 손으로 적은 검증 기록만 있습니다.
- 방어 계획 저장과 검증 실행은 지원하지 않는다는 안내가 나옵니다.

SIEM까지 보여 주려면 실제 스택에서 [공격 트래픽](#공격-트래픽-만들기)을 쓰세요.

## 초기화

필요한 만큼만 지우세요. 아래로 갈수록 많이 지웁니다.

| 하려는 일 | 지워지는 것 | 되돌릴 수 있나 |
| --- | --- | --- |
| [샘플 로그만 새로](#샘플-로그만-새로-만들기) | 샘플 인덱스 | 다시 만들어짐 |
| [실습 대상만](#실습-대상만-처음-상태로) | Juice Shop에 생긴 계정과 주문 | 아니요 |
| [저장한 시점으로](#저장한-시점으로-되돌리기) | 저장한 뒤에 바뀐 것 전부 | 예(직전 상태를 자동 백업) |
| [OpenSearch 전체](#opensearch-전체-초기화) | 모든 로그, 탐지 결과, 비밀번호, 인증서 | 백업이 있을 때만 |
| [앱까지 전체](#앱까지-전체-초기화) | 위의 것과 작업, 취약점, 대화, 설정 | 백업이 있을 때만 |

### 샘플 로그만 새로 만들기

```bash
./scripts/opensearch-start.sh
```

샘플을 다시 넣지 않고 지우기만 하려면 인덱스를 삭제합니다. `{"acknowledged":true}`가 나오면 성공입니다.

```bash
sed -n 's/^PRACTICE_OS_ADMIN_PASSWORD=\(.*\)/user = "admin:\1"/p' .local-runtime/practice-opensearch/compose.env |
  curl --config - --silent --show-error --cacert .local-runtime/practice-opensearch/tls/root-ca.pem \
    -X DELETE "https://127.0.0.1:9201/practice-sample-web"
```

### 실습 대상만 처음 상태로

Juice Shop은 뜰 때마다 처음 상태로 돌아갑니다. 시연 중에 만든 계정과 주문이 사라집니다. 로그와 앱의 데이터는 그대로입니다.

```bash
docker compose --env-file .env.local -f docker-compose.local.yml restart test-juice-shop
```

### 저장한 시점으로 되돌리기

같은 시연을 여러 번 한다면 이 방법이 가장 편합니다. 작업, 취약점, 설정, 로그가 모두 저장한 때로 돌아갑니다.

1. 저장해 둔 백업의 이름을 봅니다.

   ```bash
   ls backups/demo
   ```

2. 무엇이 바뀌는지 먼저 확인합니다. `--yes`가 없으면 아무것도 바꾸지 않습니다.

   ```bash
   ./scripts/local-restore.sh backups/demo/aegisloop-<날짜-시각>
   ```

3. 되돌립니다. 그동안 앱이 멈춥니다.

   ```bash
   ./scripts/local-restore.sh backups/demo/aegisloop-<날짜-시각> --yes
   ```

되돌린 뒤에는 두 가지를 더 합니다.

1. 감사 프록시를 연습용 설정으로 다시 띄웁니다. 되돌리기가 프록시도 기본 설정으로 띄우기 때문입니다. 트래픽을 보내기 전에 `ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh`를 실행하세요.
2. 로그의 시각도 저장한 때 그대로이므로, [시연 직전](#시연-직전)의 순서로 샘플과 트래픽을 다시 넣으세요.

되돌리기 직전의 상태는 `backups/before-restore/`에 남습니다. 연습을 되풀이하면 쌓이므로 필요 없는 것은 지우세요.

### OpenSearch 전체 초기화

> **되돌릴 수 없습니다.** 남겨 둘 로그가 있으면 먼저 `./scripts/local-backup.sh --with-opensearch`를 실행하세요.

1. OpenSearch의 데이터와 비밀번호를 지웁니다.

   ```bash
   ./scripts/opensearch-stop.sh --delete-data
   ```

2. 예전 요청 기록을 옮깁니다. 원본이 `evidence-local/`에 남아 있으면 수집기가 처음부터 다시 읽어 **예전 로그가 되살아납니다.** 기록을 다시 넣고 싶다면 이 단계를 건너뜁니다. 방어 검증의 로그 근거이기도 하므로 지우지 말고 옮겨 두세요. `evidence-local/web-logs`에 넣은 다른 웹 서버의 로그도 함께 옮겨집니다. `.env.local`의 `ARTEX_WEB_LOGS_DIR`로 다른 폴더를 지정했다면 그 폴더의 로그는 다시 읽습니다.

   ```bash
   docker compose --env-file .env.local -f docker-compose.local.yml stop test-observer
   mv evidence-local "evidence-local.before-restore-$(date +%Y%m%d-%H%M%S)"
   ./scripts/local-start.sh
   ```

3. 다시 켭니다.

   ```bash
   ./scripts/opensearch-start.sh
   ```

4. 비밀번호와 인증서가 새로 만들어졌으므로 **Defensive → 로그 연결**에서 연결을 고칩니다. 고치기 전에는 SIEM 개요가 로그를 읽지 못합니다.
   - 인증서 SHA-256 지문: `.local-runtime/practice-opensearch/connection.txt`에 있는 값
   - 비밀번호: `cat .local-runtime/practice-opensearch/reader.password`로 나오는 값

### 앱까지 전체 초기화

> **되돌릴 수 없습니다.** 작업, 취약점, 대화, 설정, 로그인 비밀번호, 수집한 로그가 모두 지워집니다. 먼저 `./scripts/local-backup.sh --with-opensearch`를 실행하세요.

1. 컨테이너와 데이터 볼륨을 지웁니다.

   ```bash
   docker compose --env-file .env.local -f docker-compose.local.yml --profile remote-access --profile opensearch down --volumes
   ```

2. 볼륨 밖에 있는 작업 파일과 요청 기록을 옮깁니다. DB의 번호가 1부터 다시 시작하므로, 남겨 두면 새 작업이 예전 작업의 폴더를 함께 쓰게 됩니다.

   ```bash
   mv data "data.before-restore-$(date +%Y%m%d-%H%M%S)"
   mv evidence-local "evidence-local.before-restore-$(date +%Y%m%d-%H%M%S)"
   ```

3. 로그 연결을 다시 등록하도록 표시를 지웁니다.

   ```bash
   rm -f .local-runtime/practice-opensearch/connected
   ```

4. 앱을 띄웁니다.

   ```bash
   ./scripts/local-start.sh
   ```

5. `http://127.0.0.1:8787/setup/`에서 관리자 비밀번호를 정하고, **시스템 → LLM**에서 모델을 연결합니다.
6. 계정, 탐지 규칙, 샘플 로그, 로그 연결을 준비합니다.

   ```bash
   ./scripts/opensearch-start.sh
   ```

설치 자체를 지우려면 [설치 지우기](INSTALL_GUIDE_KO.md#설치-지우기)를 보세요.

## 잘 안 될 때

| 증상 | 확인할 것 |
| --- | --- |
| SIEM 개요가 비어 있음 | 샘플 로그만 넣었다면 정상입니다. [공격 트래픽](#공격-트래픽-만들기)을 보내고 1–2분 기다립니다. 기간과 연결 선택도 확인합니다 |
| 출발지가 `10.210.1.1` 같은 주소 하나로만 보임 | `ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh`를 실행하고 트래픽을 다시 보냅니다 |
| 한 출발지의 요청이 모두 403으로 돌아옴 | 예전에 승인한 차단이 남아 있습니다. SIEM 개요의 **실습 프록시 차단**에서 해제합니다 |
| Dashboards의 지역 패널이 비어 있음 | 샘플이 24시간보다 오래됐습니다. `./scripts/opensearch-start.sh`를 다시 실행합니다 |
| 초기화했는데 예전 요청이 다시 보임 | `evidence-local/`이 남아 있어 수집기가 다시 읽은 것입니다. [OpenSearch 전체 초기화](#opensearch-전체-초기화)의 2단계를 봅니다 |
| 초기화한 뒤 로그 연결이 실패함 | 저장된 연결이 예전 비밀번호와 인증서 지문을 씁니다. 같은 절의 4단계대로 고칩니다 |

## 주의

- 샘플 로그와 발생기의 트래픽은 실제 공격 기록이 아닙니다. 시연할 때 연습용 데이터라고 밝히세요.
- 트래픽 발생기는 이 기기나 사설망의 실습 대상에만 보냅니다. 운영 서비스를 시연 대상으로 쓰지 마세요.
- `backups/`, `data.before-restore-*`, `evidence-local.before-restore-*`에는 비밀값이나 요청 기록이 들어 있습니다. Git에는 올라가지 않지만, 다른 곳으로 옮길 때 주의하세요.
