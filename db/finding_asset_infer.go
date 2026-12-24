package db

import (
	"database/sql"
	"fmt"
	"log"
	"regexp"
	"strings"
)

// 취약점이 어느 자산의 것인지 신고에 빠졌을 때 찾는다. 모델이 직접 적을 때 고르는
// 것과 같은 호스트 수준 자산(서비스, 없으면 서브도메인·루트 도메인·IP) 하나만 고른다.
// 근거에는 로그인처럼 거쳐 간 요청의 주소도 섞이므로 엔드포인트에는 붙이지 않는다.

const settingFindingAssetsLinked = "finding_assets_linked_v1"

var findingURLPattern = regexp.MustCompile("(?i)https?://[^\\s\"'`<>\\\\)}|]+")

type findingHost struct {
	host string
	port int
}

// inferFindingAssetTx returns the one host-level asset of the task that the text
// of a finding points at, or 0 when nothing matches or more than one does: a
// finding without an asset is better than one filed under the wrong target. Only
// a finding that names no address at all falls back to the targets of its intent.
func inferFindingAssetTx(tx *sql.Tx, taskID, intentID int64, texts ...string) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	hosts := findingHosts(texts...)
	if len(hosts) == 0 && intentID > 0 {
		var err error
		if hosts, err = findingHostRows(tx, `SELECT DISTINCT lower(COALESCE(NULLIF(a.domain,''),a.ip,'')), COALESCE(a.port,0)
FROM exploration_anchors x JOIN assets a ON a.id=x.asset_id WHERE x.node_id=$1`, intentID); err != nil {
			return 0, err
		}
	}
	var found int64
	for _, h := range hosts {
		if h.host == "" {
			continue
		}
		var id int64
		err := tx.QueryRow(`SELECT id FROM assets
WHERE $1 = ANY(task_ids) AND (lower(domain)=$2 OR ip=$2)
  AND ((type='service' AND port=$3) OR type IN ('subdomain','root_domain','ip'))
ORDER BY (type='service') DESC, (type='subdomain') DESC, id LIMIT 1`, taskID, h.host, h.port).Scan(&id)
		if err == sql.ErrNoRows {
			continue // 이 작업의 대상이 아닌 주소(공격 페이로드의 외부 주소, 참고 링크)
		}
		if err != nil {
			return 0, fmt.Errorf("취약점의 자산 찾기: %w", err)
		}
		if found != 0 && found != id {
			return 0, nil
		}
		found = id
	}
	return found, nil
}

func findingHosts(texts ...string) []findingHost {
	seen := map[findingHost]bool{}
	var out []findingHost
	for _, raw := range findingURLPattern.FindAllString(strings.Join(texts, "\n"), -1) {
		host, port, _ := parseURL(raw)
		if h := (findingHost{host, port}); host != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func findingHostRows(tx *sql.Tx, query string, args ...any) ([]findingHost, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []findingHost
	for rows.Next() {
		var h findingHost
		if err := rows.Scan(&h.host, &h.port); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// linkFindingAssetsOnce applies the same rule, one time, to findings recorded
// before it existed. asset_ids is part of the fingerprint that defense results
// and investigations are pinned to, so a finding that has any is left alone:
// linking it would mark that evidence as out of date.
func (d *DB) linkFindingAssetsOnce() error {
	if v, _, err := d.GetSetting(settingFindingAssetsLinked); err != nil || v == "done" {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	linked, err := linkFindingAssetsTx(tx)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if linked > 0 {
		log.Printf("[pg] 자산이 비어 있던 취약점 %d건을 대상 자산에 연결했습니다", linked)
	}
	return d.SetSetting(settingFindingAssetsLinked, "done")
}

func linkFindingAssetsTx(tx *sql.Tx) (int, error) {
	type row struct {
		id, taskID, nodeID, intentID int64
		name, summary, evidence      string
	}
	rows, err := tx.Query(`SELECT f.id, f.task_id, COALESCE(f.node_id,0),
  COALESCE((SELECT min(e.src_id) FROM exploration_edges e JOIN exploration_nodes n ON n.id=e.src_id AND n.kind='intent'
            WHERE e.dst_id=f.node_id AND e.rel=$1),0), f.name, f.summary, f.evidence
FROM findings f
WHERE f.task_id IS NOT NULL AND jsonb_array_length(f.asset_ids)=0
  AND NOT EXISTS (SELECT 1 FROM finding_defense_scenarios x WHERE x.finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM finding_defense_validations x WHERE x.finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM finding_defense_replays x WHERE x.finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM finding_defense_executions x WHERE x.finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM finding_investigations x WHERE x.finding_id=f.id)
ORDER BY f.id FOR UPDATE OF f`, RelYields)
	if err != nil {
		return 0, err
	}
	var todo []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.taskID, &r.nodeID, &r.intentID, &r.name, &r.summary, &r.evidence); err != nil {
			rows.Close()
			return 0, err
		}
		todo = append(todo, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	linked := 0
	for _, r := range todo {
		id, err := inferFindingAssetTx(tx, r.taskID, r.intentID, r.name, r.summary, r.evidence)
		if err != nil {
			return 0, err
		}
		if id == 0 {
			continue
		}
		if _, err := tx.Exec(`UPDATE findings SET asset_ids=jsonb_build_array($2::bigint) WHERE id=$1`, r.id, id); err != nil {
			return 0, err
		}
		if r.nodeID > 0 {
			if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, r.nodeID, id); err != nil {
				return 0, err
			}
		}
		linked++
	}
	return linked, nil
}
