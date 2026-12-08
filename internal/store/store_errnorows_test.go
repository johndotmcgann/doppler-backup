package store

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// wrappedNoRowsDriver returns sql.ErrNoRows wrapped in another error from
// every query, exercising the errors.Is checks in Store rather than relying
// on QueryRow.Scan returning the bare sentinel.
type wrappedNoRowsDriver struct{}

const wrappedNoRowsDriverName = "store-test-wrapped-no-rows"

func init() {
	sql.Register(wrappedNoRowsDriverName, wrappedNoRowsDriver{})
}

func (wrappedNoRowsDriver) Open(string) (driver.Conn, error) {
	return wrappedNoRowsConn{}, nil
}

type wrappedNoRowsConn struct{}

func (wrappedNoRowsConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}

func (wrappedNoRowsConn) Close() error { return nil }

func (wrappedNoRowsConn) Begin() (driver.Tx, error) {
	return nil, errors.New("not implemented")
}

func (wrappedNoRowsConn) Query(string, []driver.Value) (driver.Rows, error) {
	return nil, fmt.Errorf("query failed: %w", sql.ErrNoRows)
}

func (wrappedNoRowsConn) Exec(string, []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func TestWrappedErrNoRowsIsTreatedAsMissing(t *testing.T) {
	db, err := sql.Open(wrappedNoRowsDriverName, "")
	if err != nil {
		t.Fatalf("open fake database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	st := &Store{db: db}

	if has, err := st.HasSalt(); err != nil || has {
		t.Fatalf("HasSalt: has=%v err=%v, want false, nil", has, err)
	}

	if _, _, err := st.CurrentSalt(); err == nil || !strings.Contains(err.Error(), "no backups exist yet") {
		t.Fatalf("CurrentSalt: err=%v, want no-backups error", err)
	}

	snap, err := st.GetSnapshot(1)
	if err != nil || snap != nil {
		t.Fatalf("GetSnapshot: snap=%v err=%v, want nil, nil", snap, err)
	}

	salt, _, err := st.EnsureSalt(func() ([]byte, error) { return []byte("generated-salt-0"), nil }, testKDFParams)
	if err != nil {
		t.Fatalf("EnsureSalt: %v", err)
	}
	if string(salt) != "generated-salt-0" {
		t.Fatalf("EnsureSalt: salt=%q, want generated salt", salt)
	}
}
