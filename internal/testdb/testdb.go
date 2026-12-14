package testdb

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// Run executes one package's tests inside a PostgreSQL schema private to this
// process. Concurrent invocations of the same package therefore never share
// tasks, settings, or assets, and cleanup touches only this process's schema.
func Run(m *testing.M, name string) int {
	dsn, _, err := config.PostgresDSN()
	if err != nil {
		return m.Run() // tests that need PG skip themselves
	}
	u, err := url.Parse(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "testdb: invalid PostgreSQL URL: %v\n", err)
		return 1
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		fmt.Fprintf(os.Stderr, "testdb: random schema suffix: %v\n", err)
		return 1
	}
	schema := fmt.Sprintf("artex_test_%s_%x", sanitize(name), nonce)
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "testdb: open PostgreSQL: %v\n", err)
		return 1
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		fmt.Fprintf(os.Stderr, "testdb: PostgreSQL unavailable, refusing to run tests against an unisolated schema: %v\n", err)
		return 1
	}
	if _, err := admin.Exec(`CREATE SCHEMA "` + schema + `"`); err != nil {
		fmt.Fprintf(os.Stderr, "testdb: create schema %s: %v\n", schema, err)
		return 1
	}
	drop := func() error {
		_, err := admin.Exec(`DROP SCHEMA IF EXISTS "` + schema + `" CASCADE`)
		return err
	}
	defer func() {
		if err := drop(); err != nil {
			fmt.Fprintf(os.Stderr, "testdb: cleanup schema %s: %v\n", schema, err)
		}
	}()
	testURL := *u
	query := testURL.Query()
	// Replace rather than append: a base DSN that carries its own search_path
	// would otherwise win over the test schema in the server's option handling.
	query.Set("options", "-c search_path="+schema)
	testURL.RawQuery = query.Encode()
	if err := os.Setenv("ARTEX_PG_DSN", testURL.String()); err != nil {
		fmt.Fprintf(os.Stderr, "testdb: set test DSN: %v\n", err)
		return 1
	}

	code := m.Run()
	return code
}

func sanitize(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "suite"
	}
	if b.Len() > 24 {
		return b.String()[:24]
	}
	return b.String()
}
