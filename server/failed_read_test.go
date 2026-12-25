package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// failingQueries is a database that fails one of the queries it is asked.
type failingQueries struct {
	driver.Connector
	mu     sync.Mutex
	times  map[string]int // how often each query was asked since the last reset
	order  []string
	fail   string // the query that fails
	turn   int    // when it is asked for this time
	failed bool
}

func (f *failingQueries) reset(fail string, turn int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.times, f.order = map[string]int{}, nil
	f.fail, f.turn, f.failed = fail, turn, false
}

// asked lists the queries since the last reset with how often each was asked.
func (f *failingQueries) asked() ([]string, map[string]int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.order), maps.Clone(f.times)
}

func (f *failingQueries) hasFailed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed
}

// ask counts a query. Two that differ only in a number are the same one, asked for
// another row; two settings are not.
func (f *failingQueries) ask(query string, args []driver.NamedValue) error {
	query = strings.Join(strings.Fields(query), " ")
	for _, arg := range args {
		if text, ok := arg.Value.(string); ok {
			query += " | " + text
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.times[query] == 0 {
		f.order = append(f.order, query)
	}
	f.times[query]++
	if query != f.fail || f.times[query] != f.turn {
		return nil
	}
	f.failed = true
	return errors.New("connection reset")
}

func (f *failingQueries) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := f.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &failingConn{c.(*stdlib.Conn), f}, nil
}

type failingConn struct {
	*stdlib.Conn
	db *failingQueries
}

func (c *failingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.db.ask(query, args); err != nil {
		return nil, err
	}
	return c.Conn.QueryContext(ctx, query, args)
}

func (c *failingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.db.ask(query, args); err != nil {
		return nil, err
	}
	return c.Conn.ExecContext(ctx, query, args)
}

// failingDB lets the test fail the queries of d.
func failingDB(t *testing.T, d *db.DB) *failingQueries {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	f := &failingQueries{Connector: stdlib.GetConnector(*cfg)}
	f.reset("", 0)
	whole := d.DB
	d.DB = sql.OpenDB(f)
	t.Cleanup(func() { _ = d.DB.Close(); d.DB = whole })
	return f
}

// answersWithout reports whether an address may answer without what the query reads.
func answersWithout(route, query string) bool {
	switch {
	case strings.Contains(query, "FROM agents WHERE key=$1"):
		// Which model an agent is bound to, for the status of a task. Without it the
		// global one counts, as for an agent bound to none.
		return route != "/api/agents/{key}"
	case route == "/api/defensive/hunts/trends":
		return strings.Contains(query, "FROM assets") // says so: inventory.available is false
	case route == "/api/exploration/nodes":
		return strings.Contains(query, "exploration_anchors") // labels beside a node, logged
	case route == "/api/skills", route == "/api/tools":
		// The list comes from elsewhere. How often each was used is logged as missing.
		return strings.Contains(query, "tool_usage") || strings.Contains(query, "aggregate_stats") || strings.Contains(query, "AS calls")
	case route == "/api/exploration/findings/export":
		return !strings.Contains(query, "FROM findings f") // answers 422 with the reason
	}
	return false
}

// A read that failed must not look like an empty answer: a screen would show "none" or
// zero, and a form filled with defaults would be saved over what is stored. Every GET
// address in the source is asked again for each query it makes, with that query failing.
func TestFailedReadIsNotAnEmptyAnswer(t *testing.T) {
	s, finding, ask := trafficEvidenceServer(t)
	row := func(table, columns, values string, args ...any) string {
		t.Helper()
		var id int64
		if err := s.m.pg.QueryRow(`INSERT INTO `+table+`(`+columns+`) VALUES (`+values+`) RETURNING id`, args...).Scan(&id); err != nil {
			t.Fatal(table, err)
		}
		t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM `+table+` WHERE id=$1`, id) })
		return strconv.FormatInt(id, 10)
	}
	name, findingID := uuid.NewString(), strconv.FormatInt(finding.FindingID, 10)
	task := s.m.List()[0].ID
	evidence := `{"title":"t","question":"q","source_kind":"upload","scope":{},"analysis":{"summary":"s","observed_count":0,"known_artex_count":0,"unattributed_count":0},"collection":{"complete":true}}`
	ids := map[string]string{ // the rest of the addresses ask for number 1, which need not exist
		"/api/tasks/{id}":                task,
		"/api/exploration/findings/{id}": findingID,
		"/api/companies/{id}":            row("companies", "name,nkey", "$1,$1", name),
		"/api/conversations/{id}":        row("conversations", "agent_key", "'worker'"),
		"/api/defensive/hunts/{id}":      row("defensive_hunts", "status,request", `'completed','{"term":"t"}'`),
		"/api/defensive/cases/{id}":      row("defensive_cases", "payload", "$1", evidence),
		"/api/intercept/history/{id}":    row("intercept_pending", "tool_name,status", "'Bash','allowed'"),
		"/api/intercept/pending/{id}":    row("intercept_pending", "tool_name", "'Bash'"),
		"/api/llm/records/{id}":          row("llm_records", "model", "$1", name),
	}
	investigation := row("finding_investigations", "finding_id,evidence_version,source_fingerprint,payload", "$1,0,$2,$3", findingID, strings.Repeat("0", 32), evidence)

	broken := failingDB(t, s.m.pg)
	param := regexp.MustCompile(`\{[^}]+\}`)
	path := func(route string) string {
		for prefix, id := range ids {
			if strings.HasPrefix(route, prefix) {
				route = strings.Replace(route, "{id}", id, 1)
			}
		}
		route = strings.NewReplacer("{key}", "worker", "{investigationID}", investigation).Replace(route)
		return param.ReplaceAllString(route, "1") + "?task=" + task
	}
	answered := 0
	for _, route := range getRoutes(t) {
		broken.reset("", 0)
		if ask("GET", path(route), "").Code == 200 {
			answered++
		}
		queries, times := broken.asked()
		for _, query := range queries {
			// The first and the last time: a query for each row would take forever.
			for _, turn := range slices.Compact([]int{1, times[query]}) {
				broken.reset(query, turn)
				got := ask("GET", path(route), "")
				if broken.hasFailed() && got.Code < 500 && !answersWithout(route, query) {
					t.Errorf("%s answers %d although a query failed: %.200s", route, got.Code, query)
				}
			}
		}
	}
	if answered < 100 {
		t.Errorf("only %d addresses had something to answer", answered)
	}
}

// getRoutes lists the GET addresses of the API, except the ones that keep streaming.
func getRoutes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	registered := regexp.MustCompile(`"GET (/api/[^"]+)"`)
	seen := map[string]bool{}
	var out []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range registered.FindAllStringSubmatch(string(source), -1) {
			route := m[1]
			if !seen[route] && !strings.Contains(route, "/stream") && !strings.HasSuffix(route, "/events") {
				out = append(out, route)
			}
			seen[route] = true
		}
	}
	slices.Sort(out)
	return out
}

// While the rules or the settings of the model's judgement cannot be read, nobody knows
// whether the user wanted to stop a command or to be asked, so it does not run.
func TestCommandDoesNotRunWhileItsRulesCannotBeRead(t *testing.T) {
	m := diagnosticManagerFixture(t)
	m.interceptor.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{Action: "allow"}, nil
	})
	broken := failingDB(t, m.pg)
	hooks := guard.NewWithInterceptor(m.interceptor).Hooks()
	call := func() (blocked bool, reason string) {
		blocked, reason, _ = hooks.PreToolUse(context.Background(), "Bash", []byte(`{"command":"true"}`))
		return blocked, reason
	}
	m.interceptor.Invalidate()
	broken.reset("", 0)
	if blocked, reason := call(); blocked {
		t.Fatal(reason)
	}
	queries, _ := broken.asked()
	if len(queries) < 3 { // the rules, the tools they apply to, the model's settings
		t.Fatalf("the call asked only for %q", queries)
	}
	for _, query := range queries {
		m.interceptor.Invalidate()
		broken.reset(query, 1)
		blocked, reason := call()
		if !blocked || !strings.Contains(reason, "읽지 못해 실행하지 않았습니다") {
			t.Errorf("blocked = %v (%s) without %.150s", blocked, reason, query)
		}
		if blocked, reason := call(); blocked {
			t.Errorf("still blocked (%s) once it could be read: %.150s", reason, query)
		}
	}
	denied, err := m.pg.Exec(`DELETE FROM intercept_pending WHERE status='denied' AND reason LIKE '%읽지 못해 실행하지 않았습니다%'`)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := denied.RowsAffected(); n != int64(len(queries)) {
		t.Errorf("%d of %d refusals are in the approval history", n, len(queries))
	}
}
