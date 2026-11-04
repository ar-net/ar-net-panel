package audit_test

import (
	"context"
	"os"
	"testing"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func TestDBChain(t *testing.T) {
	dsn := os.Getenv("ARNET_TEST_DSN")
	if dsn == "" {
		t.Skip("ARNET_TEST_DSN not set")
	}
	mdsn := os.Getenv("ARNET_TEST_MIGRATE_DSN")
	if mdsn == "" {
		mdsn = dsn
	}
	ctx := context.Background()
	if _, err := store.Migrate(ctx, mdsn, ""); err != nil {
		t.Fatal(err)
	}
	pool, err := store.Connect(ctx, dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	l := &audit.Logger{DB: pool}
	for i, ip := range []string{"10.0.0.1", "2001:db8::1", "::ffff:192.0.2.5", "", "garbage"} {
		if err := l.Record(ctx, audit.Entry{ActorType: "system", ActorID: "test", IP: ip, Action: "test.entry", Details: map[string]any{"i": i, "s": "<zażółć>", "f": 1.5, "nested": map[string]any{"b": []any{1, "x"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := l.VerifyAll(ctx)
	if err != nil || !res.OK || res.Count < 5 {
		t.Fatalf("verify: %+v %v", res, err)
	}
	items, err := l.List(ctx, 3, 0)
	if err != nil || len(items) != 3 || items[0].Seq < items[1].Seq {
		t.Fatalf("list: %v %v", items, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE audit_log SET action='x'"); err == nil {
		t.Fatal("update must fail")
	}
}
