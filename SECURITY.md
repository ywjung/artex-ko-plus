# 보안 정책

AegisLoop 자체의 취약점을 찾았다면 공개된 곳(풀 리퀘스트, 블로그, 게시판)에 적기 전에 비공개로 알려 주세요.

## 알리는 방법

이 저장소의 **Security → Advisories → [Report a vulnerability](https://github.com/ywjung/artex-ko-plus/security/advisories/new)** 에 적습니다. GitHub에 로그인해야 하며, 알린 사람과 저장소 관리자만 볼 수 있습니다. 고친 뒤에 함께 공개합니다.

다음을 적어 주시면 빨리 확인할 수 있습니다.

- 버전: 화면 위쪽에 보이는 값, 또는 `./scripts/local-status.sh`의 **버전**
- 설치한 기기(Linux 서버, macOS, Windows)와 다른 PC에서 접속하게 했는지
- 재현 순서와, 그 결과 무엇을 할 수 있는지
- 관련 요청·응답이나 로그. 실제 대상의 주소, 개인정보, 비밀번호와 토큰은 지우고 보내 주세요.

## 고치는 버전

`main`에서 자동 검사를 통과한 마지막 버전만 고칩니다. 공개 이미지의 `latest`가 그 버전이고, `./scripts/local-update.sh`가 거기까지 받습니다. 예전 버전에 수정을 따로 내지는 않습니다.

## 다루는 것과 다루지 않는 것

앱(서버와 화면), 설치·운영 스크립트, 공개 이미지의 취약점을 다룹니다. 특히 다음을 알려 주시면 도움이 됩니다.

- 로그인이나 접속 허용 목록을 거치지 않고 앱에 닿는 문제
- 에이전트가 시킨 명령이 앱의 비밀값에 닿거나, 정해 둔 작업 범위와 승인 규칙을 벗어나는 문제
- 진단 대상이 보낸 내용이나 불러온 로그가 화면이나 에이전트를 조종하는 문제

다음은 다루지 않습니다.

- 일부러 취약하게 만든 실습 대상(`test-juice-shop`, `lab/`)의 취약점
- [README의 컨테이너 구성](README.md#컨테이너-구성)과 [서버에 설치해 팀이 함께 쓰기](README.md#서버에-설치해-팀이-함께-쓰기)에 이미 적어 둔 제한
- 함께 쓰는 오픈소스의 알려진 취약점. 자동 점검이 주마다 확인합니다. 이 앱에서 실제로 문제가 된다면 알려 주세요.
- 이 도구로 다른 서비스에서 찾은 취약점. 그 서비스의 운영자에게 알리세요.

## In English

Please report vulnerabilities in AegisLoop privately through [Report a vulnerability](https://github.com/ywjung/artex-ko-plus/security/advisories/new) on the Security tab, in English or Korean, before disclosing them anywhere public. Only the latest version that has passed the automated checks (the `latest` image) receives fixes. The intentionally vulnerable lab targets are out of scope. For a vulnerability you found in another service with this tool, contact the operator of that service.
