package db

import "fmt"

// 한국어화 이전 버전이 한 번만 시드해 둔 중국어 기본값을 한국어로 바꾸는 1회성 마이그레이션.
//
// 내장 차단 규칙(intercept_rules v1·v2·v3)과 내장 자산 차단 규칙(asset_intercept_rules)은 설정
// 플래그 + ON CONFLICT DO NOTHING 으로 딱 한 번만 들어가므로, 시드 코드만 한국어로 바꾸면 이미
// 설치된 DB 에는 중국어 이름·메시지가 그대로 남아 설정 화면에 보인다. 여기서는 사용자가 손대지
// 않은 행만 바꾸려고 "이전 기본값과 글자 그대로 같은 값"만 갱신한다(이름·메시지를 따로 비교).
// 아래 중국어 문자열은 화면에 쓰이지 않는 비교용 이전 값이다.
//
// 같은 이유로 schema.sql 트리거·백필이 넣던 작업 자산 출처 요약, 재검증 대화 삭제 오류,
// 프롬프트 버전 note 의 이전 중국어 기본값도 함께 바꾼다.

type koRuleRename struct{ oldName, oldMessage, newName, newMessage string }

var koLegacyInterceptRules = []koRuleRename{
	{"[内置] 递归强制删除 rm -rf", "禁止执行递归强制删除（rm -rf / rm --recursive），可能永久损坏系统或靶机环境",
		"[내장] 재귀 강제 삭제 rm -rf", "재귀 강제 삭제(rm -rf / rm --recursive) 실행 금지: 시스템이나 대상 머신 환경이 영구적으로 손상될 수 있습니다"},
	{"[内置] 删除系统关键目录", "禁止删除系统关键路径",
		"[내장] 시스템 핵심 디렉터리 삭제", "시스템 핵심 경로 삭제 금지"},
	{"[内置] 磁盘格式化 mkfs", "禁止格式化磁盘（mkfs）",
		"[내장] 디스크 포맷 mkfs", "디스크 포맷(mkfs) 금지"},
	{"[内置] 覆写磁盘设备 dd", "禁止使用 dd 覆写磁盘设备",
		"[내장] 디스크 장치 덮어쓰기 dd", "dd 로 디스크 장치 덮어쓰기 금지"},
	{"[内置] Fork 炸弹", "禁止执行 Fork 炸弹",
		"[내장] Fork 폭탄", "Fork 폭탄 실행 금지"},
	{"[内置] 关机 / 重启", "禁止执行关机或重启命令",
		"[내장] 종료 / 재부팅", "종료 또는 재부팅 명령 실행 금지"},
	{"[内置] 杀死全部进程", "禁止 kill -9 -1 或 killall -9（杀死所有进程）",
		"[내장] 모든 프로세스 강제 종료", "kill -9 -1 또는 killall -9(모든 프로세스 강제 종료) 금지"},
	{"[内置] 磁盘擦除 shred / wipe", "禁止对磁盘设备执行 shred/wipe 擦除",
		"[내장] 디스크 소거 shred / wipe", "디스크 장치에 대한 shred/wipe 소거 금지"},
	{"[内置] 清空防火墙规则", "禁止清空防火墙规则（iptables -F / nft flush）",
		"[내장] 방화벽 규칙 초기화", "방화벽 규칙 초기화(iptables -F / nft flush) 금지"},
	{"[内置] SQL DROP DATABASE / TABLE / SCHEMA", "禁止执行 DROP 操作，可能不可逆地销毁数据库对象",
		"[내장] SQL DROP DATABASE / TABLE / SCHEMA", "DROP 작업 실행 금지: 데이터베이스 객체가 되돌릴 수 없게 파괴될 수 있습니다"},
	{"[内置] SQL TRUNCATE", "禁止执行 TRUNCATE，可能清空数据表所有数据",
		"[내장] SQL TRUNCATE", "TRUNCATE 실행 금지: 테이블의 모든 데이터가 지워질 수 있습니다"},
	{"[内置] MongoDB drop / dropDatabase", "禁止执行 MongoDB drop 操作",
		"[내장] MongoDB drop / dropDatabase", "MongoDB drop 작업 실행 금지"},
	{"[内置] Redis FLUSHALL / FLUSHDB", "禁止执行 Redis FLUSHALL / FLUSHDB，可能清空全部缓存数据",
		"[내장] Redis FLUSHALL / FLUSHDB", "Redis FLUSHALL / FLUSHDB 실행 금지: 모든 캐시 데이터가 지워질 수 있습니다"},
	{"[内置] curl / wget 发送 DELETE 请求", "禁止通过 curl/wget 发送 HTTP DELETE 请求，可能删除目标系统数据",
		"[내장] curl / wget 으로 DELETE 요청 전송", "curl/wget 으로 HTTP DELETE 요청 전송 금지: 대상 시스템 데이터가 삭제될 수 있습니다"},
	{"[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）", "禁止使用 Python HTTP 客户端发送 DELETE 请求",
		"[내장] Python HTTP 클라이언트 DELETE(requests/httpx/aiohttp)", "Python HTTP 클라이언트로 DELETE 요청 전송 금지"},
	{"[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）", "禁止在脚本中声明并发送 HTTP DELETE 请求",
		"[내장] 스크립트 내 HTTP DELETE 메서드 선언(JS/공통)", "스크립트에서 HTTP DELETE 요청 선언·전송 금지"},
	{"[内置] 批量清空 / 清除接口路径", "禁止调用批量清空或销毁类接口（/clear /wipe /flush /purge 等）",
		"[내장] 일괄 초기화 / 삭제 API 경로", "일괄 초기화·파괴 계열 API 호출 금지(/clear /wipe /flush /purge 등)"},
	{"[内置] 破坏性系统命令", "破坏性命令被拒绝（rm -rf / / mkfs / dd / fork bomb / 关机重启 / 覆写磁盘设备）",
		"[내장] 파괴적 시스템 명령", "파괴적 명령이 거부되었습니다(rm -rf / / mkfs / dd / fork bomb / 종료·재부팅 / 디스크 장치 덮어쓰기)"},
	{"[内置] 数据外泄管道", "疑似数据外泄管道被拒绝（命令输出经 curl/wget/nc 外传）",
		"[내장] 데이터 유출 파이프", "데이터 유출 의심 파이프가 거부되었습니다(명령 출력을 curl/wget/nc 로 외부 전송)"},
	{"[内置] 删除类接口路径", "禁止调用删除类接口（/delete /remove /unlink /erase 等），不论使用哪种 HTTP 方法——多数应用的删除接口用 GET/POST 就能触发，同样会真实删除目标数据",
		"[내장] 삭제 계열 API 경로", "삭제 계열 API(/delete /remove /unlink /erase 등) 호출 금지: HTTP 메서드와 관계없이 적용됩니다. 대부분의 애플리케이션은 GET/POST 로도 삭제 API 가 동작해 실제로 대상 데이터가 삭제됩니다"},
}

var koLegacyAssetRuleNotes = [][2]string{
	{"[内置] 政府网站 (.gov)", "[내장] 정부 사이트 (.gov)"},
	{"[内置] 政府网站 (.gov.cn)", "[내장] 정부 사이트 (.gov.cn)"},
	{"[内置] 教育网站 (.edu)", "[내장] 교육 사이트 (.edu)"},
	{"[内置] 教育网站 (.edu.cn)", "[내장] 교육 사이트 (.edu.cn)"},
}

// koLegacyTextUpdates 는 단일 열의 이전 기본값 → 한국어 값 치환이다(table, column, old, new).
var koLegacyTextUpdates = [][4]string{
	{"task_asset_links", "source_summary", "任务执行期间自动关联", "작업 실행 중 자동 연결"},
	{"task_asset_links", "source_summary", "由历史任务资产关联迁移", "이전 작업 자산 연결에서 이전됨"},
	{"finding_retests", "error", "复测会话已删除", "재검증 대화가 삭제되었습니다"},
	{"agent_prompts", "note", "内置默认", "내장 기본값"},
	{"agent_prompts", "note", "恢复为内置默认", "내장 기본값으로 복원"},
	{"agents", "name", "漏洞复测", "취약점 재검증"},
	{"agents", "description", "从漏洞详情手动启动，读取原证据并保存独立复测结论。", "취약점 상세에서 수동으로 시작해 원본 증거를 읽고 독립적인 재검증 결론을 저장합니다."},
}

const koLegacyDefaultsSetting = "ko_localized_defaults_v1"

// localizeLegacyDefaultsKo 는 기존 DB 의 중국어 기본값을 한국어로 바꾼다. 설정 플래그로 한 번만
// 실행하며, 이전 기본값과 정확히 같은 행만 바꾸므로 사용자가 수정한 값은 건드리지 않는다.
func (d *DB) localizeLegacyDefaultsKo() error {
	if v, _, _ := d.GetSetting(koLegacyDefaultsSetting); v == "done" {
		return nil
	}
	for _, r := range koLegacyInterceptRules {
		if _, err := d.Exec(`UPDATE intercept_rules SET name=$2 WHERE name=$1`, r.oldName, r.newName); err != nil {
			return fmt.Errorf("intercept rule name %q: %w", r.oldName, err)
		}
		if _, err := d.Exec(`UPDATE intercept_rules SET message=$2 WHERE message=$1`, r.oldMessage, r.newMessage); err != nil {
			return fmt.Errorf("intercept rule message %q: %w", r.oldName, err)
		}
	}
	for _, n := range koLegacyAssetRuleNotes {
		if _, err := d.Exec(`UPDATE asset_intercept_rules SET note=$2 WHERE builtin AND note=$1`, n[0], n[1]); err != nil {
			return fmt.Errorf("asset rule note %q: %w", n[0], err)
		}
	}
	for _, u := range koLegacyTextUpdates {
		q := fmt.Sprintf(`UPDATE %s SET %s=$2 WHERE %s=$1`, u[0], u[1], u[1])
		if _, err := d.Exec(q, u[2], u[3]); err != nil {
			return fmt.Errorf("%s.%s: %w", u[0], u[1], err)
		}
	}
	return d.SetSetting(koLegacyDefaultsSetting, "done")
}
