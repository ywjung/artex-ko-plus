package evidence

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// Take the suite lock that db, agent, llmrec and server hold before anything
// touches the schema: db.Open applies it, and that DDL beside another
// package's running tests deadlocks them. Hold it on one pinned connection.
func TestMain(m *testing.M) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		os.Exit(m.Run())
	}
	os.Exit(runEvidenceSuite(m, dsn))
}

func runEvidenceSuite(m *testing.M, dsn string) int {
	pg, err := sql.Open("pgx", dsn)
	if err != nil {
		panic(err)
	}
	defer pg.Close()
	if pg.Ping() != nil {
		// A fresh server without the database yet: db.Open creates it.
		created, err := db.Open(dsn)
		if err != nil {
			panic(err)
		}
		created.Close()
	}
	conn, err := pg.Conn(context.Background())
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(7337741002)`); err != nil {
		panic(err)
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	return m.Run()
}
