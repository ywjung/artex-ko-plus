# 설치와 서버 운영

내 PC에서 혼자 쓰거나, 서버에 설치해 팀이 함께 쓰거나, 쓰던 설치를 다른 기기로 옮기는 방법입니다.

> **쉽게 말하면** 어느 경우든 **`install.sh` 하나**로 시작합니다. 이 스크립트가 기기를 확인하고, 필요한 것을 받아 띄우고, 열 주소를 알려 줍니다. 아래에서 내 경우에 맞는 절 하나만 따라 하면 됩니다.

```mermaid
flowchart TD
    A{"어떻게 쓰나?"} -- "내 PC에서 혼자" --> L["./install.sh --local"]
    A -- "서버에 두고 팀이 함께" --> N{"서버에서<br/>인터넷이 되나?"}
    N -- "예" --> S["./install.sh --server"]
    N -- "아니요" --> O["다른 기기에서<br/>오프라인 묶음 만들기"] --> S
    A -- "쓰던 설치를 옮김" --> R["백업을 가져와<br/>./install.sh --restore"]
```

| 하려는 일 | 볼 곳 |
| --- | --- |
| 내 PC에 설치 | [내 PC에 설치하기](#내-pc에-설치하기) |
| 서버에 설치 | [서버에 설치하기](#서버에-설치하기) |
| 다른 PC에서 열기 | [다른 PC에서 접속하기](#다른-pc에서-접속하기) |
| 인터넷이 없는 서버에 설치 | [인터넷이 없는 서버에 설치하기](#인터넷이-없는-서버에-설치하기) |
| 기기를 바꿈 | [쓰던 설치를 그대로 옮기기](#쓰던-설치를-그대로-옮기기) |
| 새 버전으로 올리기, 백업 | [업데이트와 백업](#업데이트와-백업) |
| 안 될 때 | [문제가 생겼을 때](#문제가-생겼을-때) |
| 더 쓰지 않음 | [설치 지우기](#설치-지우기) |

## 준비물

| 항목 | 기본 구성 | OpenSearch까지 |
| --- | --- | --- |
| Docker가 쓸 수 있는 메모리 | 6 GB 이상 | 8 GB 이상 |
| 디스크 남은 공간 | 15 GB | 22 GB |
| CPU | x86_64 또는 arm64 | 같음 |

디스크는 이미지를 받아 쓰면 5 GB쯤 덜 듭니다([이미지를 받는 경우와 빌드하는 경우](#이미지를-받는-경우와-빌드하는-경우)).

- **Docker와 Compose v2**: 프로그램을 필요한 것과 함께 묶어(컨테이너) 돌려 주는 도구입니다. 준비 방법은 아래 표에 있습니다.
- **git**: 소스를 받습니다. 오프라인 묶음으로 설치하면 필요 없습니다.
- **openssl, python3**: 원격 접속 인증서와 OpenSearch 준비에 씁니다. 서버로 쓸 때 필요합니다.

| 운영체제 | Docker 준비 |
| --- | --- |
| Linux | 없으면 `install.sh`가 물어본 뒤 공식 스크립트로 설치합니다 |
| macOS | Docker Desktop을 먼저 설치합니다 |
| Windows | Docker Desktop을 먼저 설치하고, WSL2의 Linux 터미널에서 실행합니다 |

Docker Desktop은 처음에 저절로 켜지지 않게 되어 있습니다. **Settings → General → Start Docker Desktop when you sign in to your computer**를 켜 두면, 기기를 다시 켜도 로그인할 때 앱이 함께 올라옵니다.

설치하기 전에 이 기기가 준비됐는지만 볼 수도 있습니다. 아무것도 바꾸지 않습니다.

```sh
./scripts/preflight.sh --remote
```

`!!`는 고쳐야 설치되는 것이고, `!`는 설치는 되지만 알아 두면 좋은 것입니다. `install.sh`도 시작할 때 같은 확인을 합니다.

## 내 PC에 설치하기

```sh
git clone https://github.com/ywjung/artex-ko-plus.git
cd artex-ko-plus
./install.sh --local
```

1. 처음에는 이미지(설치에 필요한 파일 묶음)를 받느라 몇 분 걸립니다.
2. 앱이 뜨면 터미널에서 관리자(`ARTEX`) 비밀번호를 정하라고 묻습니다. 엔터만 누르면 건너뛰고 나중에 화면에서 정합니다.
3. 끝나면 열 주소가 나옵니다. 이어서 [처음 시작하기](GETTING_STARTED_KO.md)를 따라 하면 첫 진단까지 할 수 있습니다.

`./install.sh`만 실행하면 설치 방식을 물어봅니다.

**포트가 겹쳐도 됩니다.** 포트는 프로그램마다 쓰는 출입구 번호입니다. 처음 설치할 때 `8787` 같은 포트를 다른 프로그램이 쓰고 있으면 빈 포트로 바꿔 띄우고, 바꾼 값을 `.env.local`에 적어 둡니다. 이후의 모든 스크립트가 그 값을 따릅니다.

### Docker 없이 설치하기

`./install.sh --native`는 Go에서 직접 컴파일해 실행합니다. 특별한 이유가 없으면 위의 Docker 방식을 권합니다.

- Go 1.26 이상과 PostgreSQL이 따로 있어야 합니다. PostgreSQL이 없으면 Docker로 그것만 띄울지 물어봅니다.
- 화면까지 넣으려면 npm이 필요합니다.
- `local-start.sh`, `local-update.sh` 같은 스크립트는 Docker 설치용이라 이 방식에는 쓰지 않습니다.

### 이미지를 받는 경우와 빌드하는 경우

설치할 때 완성된 것을 받을 수도 있고, 이 기기에서 직접 만들(빌드) 수도 있습니다. 스크립트가 알아서 고르므로 평소에는 신경 쓰지 않아도 됩니다.

앱 이미지는 자동 검사를 통과한 커밋(소스의 한 버전)마다 미리 만들어 [공개 저장소](https://github.com/ywjung/artex-ko-plus/pkgs/container/artex-ko-plus)에 올려 둡니다. 설치 스크립트는 받은 소스와 **같은 커밋의 이미지가 있을 때만** 받아 씁니다. 로그인은 필요 없습니다. 처음에는 약 600 MB를 받고, 새 버전으로 올릴 때는 바뀐 부분만 받습니다.

| 이런 때 | 하는 일 |
| --- | --- |
| 받은 소스를 그대로 씀 | 이미지를 받습니다. 빌드하지 않으므로 메모리가 작은 서버에서도 됩니다 |
| 소스를 고쳤거나 폴더에 새 파일을 넣음 | 그 소스로 빌드합니다 |
| 방금 올라왔거나 검사를 통과하지 못한 커밋이라 이미지가 없음 | 빌드합니다. 이미지는 검사가 모두 끝나면(보통 10~15분 뒤) 올라옵니다. 서버에서 한 줄로 설치하거나 이미 설치한 것을 올릴 때는 검사를 통과한 버전까지만 받으므로 이런 일이 없습니다 |
| `.env.local`에 `ARTEX_PREBUILT=0`을 적음 | 늘 직접 빌드합니다. 받은 실행 파일을 쓰고 싶지 않을 때 고릅니다 |

어느 쪽이든 화면과 기능은 같습니다. 이미지에는 비밀값과 데이터가 없고, 에이전트가 쓰는 브라우저는 Debian의 Chromium입니다.

#### 보안 수정 받기

이미지에 든 OS 패키지, 특히 Chromium은 보안 수정이 자주 나옵니다. 그래서 새 커밋이 없어도 매주 월요일에 같은 버전의 이미지를 다시 만들고, 새 기기에 설치해 본 뒤 올립니다. 한 주에 한 번쯤 받는 것이 좋습니다.

| 설치한 방식 | 받는 명령 |
| --- | --- |
| 이미지를 받아 씀 | `./scripts/local-update.sh`. 약 500 MB를 받습니다 |
| 직접 빌드함 | `./scripts/local-update.sh --rebuild` |

다시 띄우기(`./scripts/local-start.sh`)는 새로 받지 않고 지금 이미지를 그대로 씁니다.

## 서버에 설치하기

서버에 한 번 설치해 두고, 허용한 PC에서 브라우저로 접속해 쓰는 방식입니다. 서버의 터미널에서 한 줄로 설치합니다. 접속할 PC의 주소는 물어볼 때 넣거나 `--allow`로 미리 줍니다. 아래 `10.20.30.15`는 예시이니 실제 주소로 바꾸세요.

```sh
curl -fsSL https://raw.githubusercontent.com/ywjung/artex-ko-plus/main/install.sh | bash -s -- --server --allow 10.20.30.15
```

받은 스크립트를 바로 실행하는 것이 꺼려지면 내용을 본 뒤 실행하세요. 하는 일은 같습니다.

```sh
git clone https://github.com/ywjung/artex-ko-plus.git
cd artex-ko-plus
./install.sh --server --allow 10.20.30.15
```

이 명령이 차례로 하는 일입니다.

```mermaid
flowchart TD
    A["Docker 확인<br/>(없으면 설치)"] --> B["메모리·디스크·<br/>포트 확인"]
    B --> C["이미지를 받아<br/>띄움"]
    C --> D["관리자<br/>비밀번호"]
    D --> E["HTTPS 접속 열기<br/>허용할 PC 등록"]
    E --> F["날마다 03:30<br/>자동 백업"]
```

| 옵션 | 하는 일 |
| --- | --- |
| `--allow <주소>` | 접속을 허용할 PC의 주소나 대역. 여러 번 줄 수 있습니다. `ssh`라고 적으면 지금 SSH로 들어온 PC의 주소를 씁니다 |
| `--name <이름,주소>` | 인증서에 넣을 서버 이름이나 고정 주소 |
| `--port <번호>` | 다른 PC가 접속할 포트(기본 8790) |
| `--opensearch` | OpenSearch, 로그 수집기, Dashboards도 켭니다. 이미지 4.6 GB를 더 받습니다 |
| `--backup`, `--no-backup` | 자동 백업을 걸지 말지 묻지 않고 정합니다 |
| `--dir <폴더>` | 한 줄로 설치할 때 소스를 받을 폴더 |
| `--yes` | 묻지 않고 기본값으로 진행합니다. 자동화 도구에서 실행할 때 씁니다. Docker가 없으면 설치하는 것까지 포함합니다 |

`--allow`, `--name`, `--port`는 `--restore`와도 함께 쓸 수 있습니다. `--dir`의 기본값은 `./artex-ko-plus`입니다. 옮길 때(`--restore`)도 자동 백업을 걸지 물어봅니다.

같은 폴더에서 다시 실행해도 데이터와 비밀번호는 그대로입니다. 설치가 중간에 멈췄으면 원인을 고친 뒤 다시 실행하면 됩니다.

### OpenSearch를 켜면

`--opensearch`를 주었거나 나중에 `./scripts/opensearch-start.sh`를 실행하면, 로그 연결 「실습 OpenSearch」가 **자동으로 등록됩니다.** 주소, 비밀번호, 인증서 지문을 옮겨 적을 필요가 없습니다. **Defensive → SIEM 개요**를 열면 바로 보입니다. 자동 등록은 처음 한 번만 하므로, 화면에서 고치거나 지운 연결을 되돌려 놓지 않습니다.

실습 대상의 로그 말고 **이미 운영하는 웹 서버의 접속 로그**도 검사할 수 있습니다. nginx·Apache·Caddy·Traefik의 로그 파일을 `evidence-local/web-logs` 폴더에 넣거나, 로그가 쌓이는 폴더를 지정합니다. 읽기만 하고 파일은 바꾸지 않습니다.

```sh
echo 'ARTEX_WEB_LOGS_DIR=/var/log/nginx' >> .env.local
./scripts/local-start.sh
```

넣기 전에 [알아 둘 점](OPENSEARCH_SIEM_GUIDE_KO.md#다른-웹-서버의-로그도-검사하기)을 먼저 읽으세요. 비밀번호와 토큰은 가리고 저장하지만 이메일 같은 개인정보는 그대로 남습니다. 2026년 12월 28일 이전에 설치했다면 로그 연결에 [스트림 두 개](OPENSEARCH_SIEM_GUIDE_KO.md#2단계-artex에-opensearch-연결-등록)도 더해야 화면에 나옵니다.

## 다른 PC에서 접속하기

앱은 설치된 기기 안에서만 열립니다(`127.0.0.1`은 자기 기기를 가리키는 주소입니다). 다른 PC는 **허용한 주소만 통과하는 HTTPS 입구**로 들어옵니다. 이 입구를 포워더라고 부릅니다. `--server`로 설치했으면 이미 켜져 있습니다.

```mermaid
flowchart LR
    P["허용한 PC"] -- "HTTPS 8790" --> F["포워더<br/>허용 목록 확인"]
    X["목록에 없는 PC"] -- "거부" --> F
    F --> A["AegisLoop 앱<br/>127.0.0.1:8787"]
```

1. 서버에서 접속할 PC의 주소를 허용합니다. 화면의 **시스템 → 접속 허용 IP**에서 해도 됩니다.

   ```sh
   ./scripts/remote-access-allow.sh 10.20.30.15 --note '보안팀 PC'
   ```

2. 그 PC의 브라우저에서 `https://<서버 주소>:8790/`을 엽니다.
3. 처음 한 번 인증서 경고가 나옵니다. 공인 기관이 아니라 서버에서 직접 만든 인증서라 그렇습니다. 설치할 때 출력된 **지문**(인증서마다 다른 고유 값)과 같은지 확인하고 계속합니다.

![접속 허용 IP 화면: 포워더 상태, 주소 입력란, 추가 버튼](guide-images/screen-access.jpg)

*1은 포워더가 켜져 있는지, 2와 3은 허용할 주소를 등록하는 곳입니다.*

| 하려는 일 | 방법 |
| --- | --- |
| 나중에 원격 접속 켜기 | `./scripts/remote-access-start.sh` |
| 끄기 | `./scripts/remote-access-stop.sh`. 허용 목록과 인증서는 남습니다 |
| 사내 인증 기관의 인증서 쓰기 | `.local-runtime/remote-access-tls/`에 `cert.pem`과 `key.pem`으로 둡니다 |
| 서버 이름을 인증서에 넣기 | `ARTEX_REMOTE_HOSTNAMES=aegis.corp.example ARTEX_REMOTE_RENEW_CERT=1 ./scripts/remote-access-start.sh` |
| 잠깐만 허용하기 | `./scripts/remote-access-allow.sh 10.20.30.15 --hours 8` |
| 허용을 거두기 | `./scripts/remote-access-allow.sh --remove 10.20.30.15` |

- **화면이 없는 서버에서 허용 목록 없이 먼저 열어 보려면** 내 PC에서 아래 명령을 실행해 둔 채 `http://127.0.0.1:8787/`을 엽니다.

  ```sh
  ssh -L 8787:127.0.0.1:8787 <계정>@<서버 주소>
  ```

- 서버 방화벽에서는 접속 포트(기본 `8790`)만 엽니다.
- **PC별 허용은 Linux의 Docker Engine에서 동작합니다.** Docker Desktop과 rootless Docker에서는 접속한 PC의 주소가 내부 주소 하나로 바뀌어 PC별로 막을 수 없습니다. 이때는 `ARTEX_REMOTE_MODE=host ./scripts/remote-access-start.sh`로 포워더를 호스트에서 실행합니다.

## 인터넷이 없는 서버에 설치하기

인터넷이 되는 기기에서 **소스와 이미지가 모두 든 파일 하나**를 만들어 옮깁니다. 서버에서는 내려받기도 빌드도 하지 않습니다.

1. 인터넷이 되는 기기에서, `git clone`으로 받은 폴더에서 묶음을 만듭니다. 기본 구성은 약 1 GB입니다.

   ```sh
   ./scripts/make-offline-bundle.sh --platform linux/amd64
   ```

   - 만드는 기기에는 Docker, git, python3가 있어야 합니다.
   - 묶음에는 마지막 커밋의 소스만 들어갑니다. 고친 파일이 있으면 먼저 커밋해야 합니다.
   - `--platform`은 **서버의 CPU**에 맞춥니다. Intel·AMD는 `linux/amd64`, ARM은 `linux/arm64`입니다. 만드는 기기와 같으면 생략합니다. 올려 둔 이미지가 있으면 받아서 담으므로 CPU가 달라도 오래 걸리지 않습니다.
   - OpenSearch까지 쓰려면 `--with-opensearch`를 붙입니다.

2. `release-artifacts/`에 생긴 파일을 서버로 옮깁니다. 출력된 SHA-256(파일이 바뀌지 않았는지 보는 값)이 옮긴 뒤에도 같은지 확인합니다.
3. 서버에서 풀고 설치합니다. 서버에는 Docker와 Compose 플러그인이 이미 있어야 합니다.

   ```sh
   tar xzf aegisloop-offline-*.tar.gz && cd aegisloop-offline-*/ && ./install.sh --server
   ```

**새 버전으로 올릴 때**는 새 묶음을 쓰던 폴더에 덮어 풀고 다시 띄웁니다. 데이터와 비밀값은 그대로입니다.

```sh
tar xzf 새묶음.tar.gz --strip-components=1 -C <쓰던 폴더> && cd <쓰던 폴더> && ./scripts/local-start.sh
```

인터넷이 없으면 달라지는 것이 두 가지 있습니다.

- AI 기능은 모델 서버에 닿아야 합니다. 내부망의 Ollama 같은 모델 서버를 **시스템 → LLM**에 등록하세요.
- 위협 동향 자동 수집과 CVE 점검처럼 외부 자료를 받는 기능은 동작하지 않습니다.

## 쓰던 설치를 그대로 옮기기

작업, 취약점, 설정, 계정, 모델 연결, 허용 목록, 로그 연결까지 그대로 옮깁니다.

```mermaid
flowchart LR
    A["쓰던 기기<br/>local-backup.sh"] --> B["백업 폴더를<br/>안전하게 옮김"] --> C["새 기기<br/>install.sh --restore"] --> D["허용할 PC와<br/>상태 확인"]
```

1. 쓰던 기기에서 백업을 만듭니다. OpenSearch를 쓰지 않으면 옵션을 뺍니다.

   ```sh
   ./scripts/local-backup.sh --with-opensearch
   ```

2. `backups/aegisloop-<날짜-시각>/` 폴더를 새 기기로 옮깁니다. **비밀번호와 키가 들어 있으니** `scp`처럼 암호화된 방법으로 옮기고, 끝나면 옮기는 데 쓴 사본을 지웁니다.
3. 새 기기에서 소스를 받아 되돌립니다.

   ```sh
   git clone https://github.com/ywjung/artex-ko-plus.git
   cd artex-ko-plus
   ./install.sh --restore ~/aegisloop-20261225-103000
   ```

직접 만든 접속 인증서는 새 기기의 주소로 다시 만들어지므로 브라우저 경고가 한 번 더 나옵니다.

### 같은 이름의 데이터가 남아 있으면

예전에 설치했던 기기에서는 설치 폴더를 지웠어도 Docker 안에 데이터(DB, OpenSearch에 쌓인 로그)가 남아 있을 수 있습니다. 새로 받은 폴더에서 설치하거나 되돌릴 때 같은 이름의 데이터가 있으면, 스크립트는 그 데이터를 건드리지 않고 멈춥니다.

| 하려는 것 | 할 일 |
| --- | --- |
| 남은 데이터는 두고 새로 설치하거나 되돌리기 | 받은 폴더에서 명령 앞에 다른 이름을 적어 다시 실행합니다(예: `ARTEX_PROJECT_NAME=aegisloop ./install.sh --restore …`). 한 줄 설치(`curl … \| bash`)로 왔어도 소스는 이미 받아져 있으므로, 그 폴더에서 `ARTEX_PROJECT_NAME=aegisloop ./install.sh --server …`처럼 실행합니다. 이름에는 영어 소문자, 숫자, `-`, `_`를 씁니다. 한 번 준 이름은 `.env.local`에 남아 다음부터도 쓰입니다 |
| 남은 데이터를 이어서 쓰기 | 그 설치의 폴더에서 실행합니다. 백업을 되돌릴 때도 그 폴더에서 하면 지금 상태를 먼저 백업합니다 |
| 남은 데이터를 지우고 새로 시작하기 | [설치 지우기](#설치-지우기)의 2번까지 하고 다시 실행합니다 |

### 새 기기에서 포트가 겹치면

| 겹친 포트 | 스크립트가 하는 일 |
| --- | --- |
| 기본 포트 | 빈 포트로 바꿔 띄우고, 바꾼 값을 알려 준 뒤 `.env.local`에 적어 둡니다 |
| 쓰던 기기의 `.env.local`에 적혀 있던 포트(직접 정했거나 처음 설치할 때 바뀌어 적힌 값) | 어느 포트인지 알려 주고 멈춥니다 |

멈췄을 때는 명령 앞에 새 포트를 적어 다시 실행합니다(예: `ARTEX_LOCAL_PORT=8887 ./install.sh --restore …`). 이렇게 준 값은 `.env.local`에 남아 다음부터도 쓰입니다.

```mermaid
flowchart TD
    A["./install.sh --restore"] --> B{"쓸 포트를 다른 프로그램이<br/>쓰고 있나?"}
    B -- "아니요" --> OK["그대로 띄움"]
    B -- "예" --> C{"그 포트가 백업의<br/>.env.local 에 적혀 있나?"}
    C -- "아니요(기본 포트)" --> D["빈 포트로 바꿔 띄우고<br/>.env.local 에 적어 둠"]
    C -- "예" --> E["어느 포트인지 알리고 멈춤<br/>→ 명령 앞에 새 포트를 적어 다시 실행"]
```

*새 기기에서 포트가 겹칠 때의 처리입니다.*

두 기기를 동시에 켜 두면 알림과 예약 작업이 양쪽에서 돌 수 있으니, 확인이 끝나면 쓰던 기기에서 `./scripts/local-stop.sh`를 실행하세요.

## 업데이트와 백업

| 하려는 일 | 명령 |
| --- | --- |
| 새 버전으로 올리기(아래에서 설명) | `./scripts/local-update.sh` |
| 상태 한 번에 보기 | `./scripts/local-status.sh` |
| 지금 백업 | `./scripts/local-backup.sh` |
| 날마다 자동 백업 걸기 | `./scripts/local-backup-schedule.sh` |
| 자동 백업이 도는지 보기 | `./scripts/local-backup-schedule.sh --status` |
| 백업으로 되돌리기 | `./scripts/local-restore.sh backups/<백업 폴더> --yes` |
| 멈추기(데이터는 남음) | `./scripts/local-stop.sh` |
| 다시 띄우기 | `./scripts/local-start.sh` |
| 비밀번호를 잊었을 때 | `./scripts/local-reset-password.sh` |
| 에이전트의 도구가 갖춰졌는지 보기 | `./scripts/verify-agent.sh` |

백업은 기본으로 설치 폴더 안의 `backups/`에 쌓입니다. 기기가 고장 나면 함께 잃으므로 가끔 다른 곳에 복사해 두세요. 백업에는 비밀값이 들어 있습니다.

### 새 버전으로 올리면 일어나는 일

`local-update.sh`는 백업부터 하고, 검사를 통과한 버전까지만 받습니다. 이미지를 준비하는 동안에는 예전 버전이 계속 돌고, 진행 중인 작업이 있으면 끝난 뒤에 올립니다.

새 버전이 없어도 한 주에 한 번쯤 실행하세요. 에이전트가 쓰는 브라우저의 보안 수정을 받습니다.

설치가 끝날 때 안내하는 `./update.sh`에서 1번을 골라도 같은 스크립트가 실행됩니다. 2번은 Docker 없이 설치한 경우의 다시 컴파일입니다.

```mermaid
flowchart TD
    A["./scripts/local-update.sh"] --> B{{"검사를 통과한 새 버전이나<br/>새로 만든 이미지가 있나?"}}
    B -- "없음" --> Z["이미 최신입니다<br/>(아무것도 바꾸지 않음)"]
    B -- "있음" --> C["백업한 뒤 소스 받기<br/>(검사를 통과한 마지막 커밋까지)"]
    C --> F["이 버전의 공개 이미지 받기<br/>(없으면 소스에서 빌드)"]
    F --> H["컨테이너 교체<br/>(이때만 잠깐 끊김)"]
    H --> I{{"앱이 응답하나?"}}
    I -- "예" --> J["올렸습니다<br/>지금 버전 표시"]
    I -- "아니요" --> K["예전 버전으로 돌아가는<br/>명령을 알려 줌"]
```

### 설정을 바꾸려면

포트, 메모리 상한 같은 값은 설치 폴더의 `.env.local`에 한 줄씩 적고 `./scripts/local-start.sh`를 다시 실행합니다. 쓸 수 있는 값은 설치 폴더의 `.env.example` 파일에 있습니다. `.env.local`에는 비밀번호가 들어 있으니 다른 사람에게 보내거나 Git에 넣지 마세요.

```sh
# 예: 앱의 메모리 상한을 8 GB로
echo 'ARTEX_MEM_LIMIT=8g' >> .env.local
./scripts/local-start.sh
```

## 문제가 생겼을 때

먼저 `./scripts/local-status.sh`를 실행합니다. `!`가 붙은 줄이 확인할 것입니다.

| 증상 | 원인과 해결 |
| --- | --- |
| 기기를 다시 켠 뒤 화면이 열리지 않음, `Docker 가 꺼져 있습니다` | Docker를 켭니다. `local-stop.sh`로 멈춰 둔 것이 아니면 앱도 함께 올라옵니다. 매번 켜지 않으려면 Docker Desktop은 [로그인할 때 켜지게](#준비물) 해 두고, Linux에서는 `sudo systemctl enable --now docker`를 한 번 실행합니다 |
| `이 사용자에게 Docker 를 쓸 권한이 없습니다` | Linux에서는 `install.sh`가 사용자를 `docker` 그룹에 넣습니다. 새로 여는 터미널에서는 다시 로그인해야 적용됩니다 |
| `포트 …: 이미 쓰고 있는 곳이 있습니다` | 처음 설치는 저절로 피합니다. 이미 설치한 뒤라면 `.env.local`의 포트를 바꾸거나 그 프로그램을 끕니다 |
| 빌드가 중간에 끊김 | 메모리가 모자란 경우가 많습니다. 고친 파일이 없으면 [빌드하지 않고 받아 쓸 수 있습니다](#이미지를-받는-경우와-빌드하는-경우). 고친 소스를 써야 하면 Docker에 6 GB 이상을 줍니다 |
| 이미지를 받지 못함 | 회사 프록시 뒤라면 Docker에도 프록시를 설정합니다. `ghcr.io`와 `docker.io`가 막혀 있으면 오프라인 묶음을 씁니다 |
| 업데이트가 `검사를 통과한 것이 어디까지인지 … 알아내지 못했습니다`로 멈춤 | `ghcr.io`에 닿지 못했습니다. 잠시 뒤 다시 실행합니다. 늘 막혀 있는 곳이라면 [검사 결과](https://github.com/ywjung/artex-ko-plus/actions)를 직접 보고 `./scripts/local-update.sh --unverified`로 받습니다 |
| 업데이트가 `새 커밋 …개는 검사가 아직 끝나지 않았거나 통과하지 못해 받지 않습니다`라고 함 | 고장이 아닙니다. 검사가 끝난 뒤 다시 실행하면 통과한 버전까지 받습니다 |
| 다른 PC에서 `연결할 수 없음` | 서버 방화벽에서 접속 포트를 열었는지, 포워더가 켜져 있는지(`local-status.sh`) 봅니다 |
| 다른 PC에서 바로 끊기거나 거부됨 | 그 PC의 주소가 허용 목록에 없습니다. VPN이나 공유기를 거치면 서버가 보는 주소가 다를 수 있습니다. **시스템 → 접속 허용 IP**의 거부된 접속에서 실제 주소를 확인합니다 |
| 인증서 경고가 계속 나옴 | 주소가 바뀌었으면 `ARTEX_REMOTE_RENEW_CERT=1 ./scripts/remote-access-start.sh`로 새로 만듭니다. 경고를 없애려면 사내 인증서를 씁니다 |
| OpenSearch가 뜨지 않음(Linux) | `sudo sysctl -w vm.max_map_count=262144`를 실행한 뒤 다시 켭니다. `install.sh --opensearch`는 이 값을 넣을지 물어봅니다 |
| 작업이 메모리 부족으로 끊김 | `.env.local`에 `ARTEX_MEM_LIMIT=8g`처럼 적고 다시 띄웁니다 |

## 설치 지우기

잠시 쓰지 않을 뿐이라면 `./scripts/local-stop.sh`로 멈추기만 하세요. 데이터가 그대로 남습니다. 아래는 이 기기에서 완전히 지우는 순서입니다.

> **되돌릴 수 없습니다.** 작업, 취약점, 설정, 수집한 로그가 모두 지워집니다. 나중에 볼 수도 있다면 먼저 `./scripts/local-backup.sh`를 실행하고, `backups/` 폴더를 설치 폴더 **밖으로** 옮겨 두세요. 그 백업으로 [다시 설치할 수 있습니다](#쓰던-설치를-그대로-옮기기).

```mermaid
flowchart TD
    A{"데이터를 나중에<br/>볼 수도 있나?"} -- "예" --> B["백업을 만들어<br/>설치 폴더 밖으로 옮김"] --> C
    A -- "아니요" --> C["자동 백업 예약 지우기"]
    C --> D["컨테이너와 데이터 지우기"]
    D --> E["설치 폴더 지우기"]
```

모두 설치 폴더에서 실행합니다.

1. 자동 백업 예약을 지웁니다. 예약을 건 적이 없으면 건너뜁니다.

   ```sh
   ./scripts/local-backup-schedule.sh --remove
   ```

2. 컨테이너와 데이터를 지웁니다. `--volumes`가 데이터베이스와 OpenSearch에 쌓인 로그까지 지웁니다.

   ```sh
   docker compose --env-file .env.local -f docker-compose.local.yml --profile remote-access --profile opensearch down --volumes
   ```

   설치 폴더를 먼저 지워서 위 명령을 쓸 수 없으면, 이름으로 지웁니다. 이름을 따로 정하지 않았으면 `artex-local`입니다.

   ```sh
   docker compose -p artex-local down --volumes
   ```

3. 설치 폴더를 지웁니다. `.env.local`의 비밀번호와 접속 인증서, 옮겨 두지 않은 백업도 함께 지워집니다. Linux에서 권한이 없다는 파일이 있으면 `sudo`를 붙입니다.

지운 뒤에도 남는 것이 있습니다.

| 남는 것 | 할 일 |
| --- | --- |
| 받아 둔 이미지 | 다른 프로그램도 함께 쓸 수 있어 남겨 둡니다. `docker image ls`로 확인하고 필요 없는 것만 `docker image rm <이름>`으로 지웁니다 |
| 서버 방화벽에서 열어 둔 접속 포트 | 직접 닫습니다 |
| 커널 설정 파일 `/etc/sysctl.d/99-aegisloop-opensearch.conf` | Linux에서 `install.sh --opensearch`로 설치했을 때만 있습니다. 다른 프로그램에 영향을 주지 않지만, 필요 없으면 지워도 됩니다 |

## 관련 문서

- 첫 진단까지 따라 하기: [처음 시작하기](GETTING_STARTED_KO.md)
- OpenSearch의 구성과 값: [OpenSearch 로그 연결 실습](OPENSEARCH_PRACTICE_KO.md)
- 접속 제한의 자세한 동작: [접속 허용 IP](SCREEN_GUIDE_KO.md#접속-허용-ip)
