package guard

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain holds the suite lock (7337741002) that db, agent, evidence, llmrec and
// server hold too. db.Open applies the schema, and that DDL beside another package's
// running tests deadlocks them under `go test ./...`.
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	os.Exit(runLockedSuite(m, dsn))
}

func runLockedSuite(m *testing.M, dsn string) int {
	pg, err := sql.Open("pgx", dsn)
	if err != nil || pg.Ping() != nil {
		return m.Run() // the tests that need the database skip themselves
	}
	defer pg.Close()
	// One pinned session: the lock belongs to it.
	conn, err := pg.Conn(context.Background())
	if err != nil {
		return m.Run()
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(7337741002)`); err != nil {
		return m.Run()
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	return m.Run()
}
