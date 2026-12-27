# compose 파일 안내

저장소 루트에 있는 `docker-compose*.yml` 파일 18개가 각각 무엇인지 적은 목록입니다. compose 파일은 어떤 컨테이너를 어떤 설정으로 함께 띄울지 적어 둔 파일입니다.

> **쉽게 말하면** **평소에 쓰는 것은 `docker-compose.local.yml` 하나**입니다. 그것도 `./scripts/local-start.sh`가 대신 띄워 주므로 직접 다룰 일은 거의 없습니다. 나머지는 선택 실습 환경이나 테스트용입니다.

띄우는 방법은 둘입니다. 스크립트가 있는 것은 스크립트로 띄웁니다. 표에 「직접 `-f`」라고 적힌 것만 `docker compose -f <파일>`로 띄웁니다.

파일을 폴더로 옮기지 마세요. compose 파일 안의 상대 경로(빌드 위치, 마운트)는 파일이 있는 폴더를 기준으로 풀리고, 스크립트와 실습 도구도 이 파일들을 루트 경로로 부릅니다. 옮기면 그 경로가 모두 깨집니다.

## 평소에 쓰는 것

| 파일 | 용도 | 띄우는 방법 |
| --- | --- | --- |
| `docker-compose.local.yml` | AegisLoop 스택 전체입니다. 앱, DB, 원격 접속 포워더, 시험 대상, OpenSearch가 모두 여기 있습니다. 컨테이너별 설명은 [README의 컨테이너 구성](../README.md#컨테이너-구성)에 있습니다 | `./scripts/local-start.sh` |

## 스택에 덧붙이는 것

`docker-compose.local.yml`과 함께 써서 앱 컨테이너에 연결이나 설정을 더합니다. 혼자서는 쓰지 않습니다.

| 파일 | 용도 | 띄우는 방법 |
| --- | --- | --- |
| `docker-compose.offensive-app.yml` | 앱을 Offensive 실습 네트워크(crAPI, Vuln-Bank)에 연결합니다 | 두 실습 네트워크(`aegis-offensive-lab`, `aegis-vuln-bank-lab`)가 모두 있으면 `local-start.sh`가 자동으로 덧붙임 |
| `docker-compose.range-bridge.yml` | 이미 만들어 둔 Windows 실습 범위(Attack Range)와 앱을 잇는 브리지를 띄웁니다 | 브리지 설정이 있으면 `local-start.sh`가 자동으로 덧붙임 |
| `docker-compose.purple-app.yml` | 앱을 따로 띄운 Purple Lab 네트워크에 연결합니다 | 직접 `-f`로 덧붙임 |
| `docker-compose.local-ag-lab.yml` | 예전 실습 DB 볼륨을 그대로 쓰면서 앱을 Purple Lab 대상에 연결합니다 | 직접 `-f`로 덧붙임 |

## 선택 실습 환경

앱과 별개의 compose 프로젝트로 뜹니다. 일부러 취약하게 만든 대상이 들어 있으므로 호스트 밖으로 열지 않습니다.

| 파일 | 용도 | 띄우는 방법 |
| --- | --- | --- |
| `docker-compose.purple-lab.yml` | Purple Lab: Juice Shop, WAF, Splunk, 로그 수집기 | `./scripts/purple-lab.sh init` 뒤 `./scripts/purple-lab.sh start --accept-splunk-terms` |
| `docker-compose.purple-lab-ag.yml` | Purple Lab에 덧붙여, 쓰던 Splunk 이미지와 데이터 볼륨을 유지합니다 | `purple-lab.yml`과 함께 `-f` |
| `docker-compose.splunk-restored.yml` | 위 두 파일에 덧붙여, 이 폴더에서 Splunk만 따로 띄웁니다 | `purple-lab.yml`, `purple-lab-ag.yml`과 함께 `-f` |
| `docker-compose.offensive-lab.yml` | Offensive 실습 대상 crAPI. 먼저 `./scripts/offensive-prepare.sh`로 소스와 비밀값을 준비합니다 | 직접 `-f` (`--env-file .local-runtime/offensive/lab.env` 필요) |
| `docker-compose.diagnostics.yml` | Offensive 진단을 실행하는 러너. 실습 대상과 따로 뜹니다 | 두 실습 네트워크를 먼저 띄운 뒤 직접 `-f` (멈추기는 `./scripts/offensive-stop.sh`) |
| `docker-compose.vuln-bank.yml` | 실습 대상 Vuln-Bank | `./scripts/vuln-bank.sh start` (`stop`, `status`) |
| `docker-compose.vuln-bank-lab.yml` | Vuln-Bank에 WAF와 로그 수집기를 붙인 방어 실습 환경 | 직접 `-f` (`.local-runtime/vuln-bank-lab/compose.env` 필요) |
| `docker-compose.attack-range.yml` | Attack Range 관리 서비스(화면, API). 클라우드 자격 증명은 넘기지 않습니다 | `./scripts/attack-range.sh init`, `build`, `start` 차례로 |

## 테스트와 측정

| 파일 | 용도 | 띄우는 방법 |
| --- | --- | --- |
| `docker-compose.test.yml` | 임시 DB와 모의 모델·Splunk로 하는 통합 테스트 | `./scripts/local-test.sh` |
| `docker-compose.hunting-test.yml` | 자율헌팅 테스트용 임시 DB와 테스트 실행기 | `./scripts/hunting-test.sh` |
| `docker-compose.bench.yml` | 원본 ARTEX의 벤치마크 측정용 구성 | 이 저장소에서는 띄울 수 없음(필요한 `Dockerfile.bench`와 `bench/`가 들어 있지 않음) |

## 그 밖

| 파일 | 용도 | 띄우는 방법 |
| --- | --- | --- |
| `docker-compose.yml` | 원본 ARTEX의 기본 구성(앱과 DB만)입니다. 이 저장소의 소스가 아니라 원본 이미지(`autumn27/artex`)를 띄우고, 화면 포트를 모든 주소에 엽니다. `local-*.sh` 스크립트는 쓰지 않습니다 | `docker compose up` (`.env`를 직접 만들어야 함) |
| `docker-compose.local-restored.yml` | 예전 DB 볼륨(`artex-local_pgdata`)을 그대로 쓰면서, 떠 있는 스택 옆에 앱을 따로 띄웁니다(화면은 `127.0.0.1:28787`). 배포 묶음에는 들어가지 않습니다 | `docker-compose.local.yml`과 함께 `-f` |
