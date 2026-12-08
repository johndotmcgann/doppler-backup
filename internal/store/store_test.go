package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

var testKDFParams = KDFParams{N: legacyScryptN, R: legacyScryptR, P: legacyScryptP}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := Create(path)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestRotateKeyReencryptsAndUpdatesSalt(t *testing.T) {
	st := openTestStore(t)

	oldSalt, _, err := st.EnsureSalt(func() ([]byte, error) { return []byte("old-salt-0123456"), nil }, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", 0, []byte("nonce1"), []byte("cipher1")); err != nil {
		t.Fatalf("save snapshot 1: %v", err)
	}
	if err := st.SaveSnapshot("proj", "prd", 0, []byte("nonce2"), []byte("cipher2")); err != nil {
		t.Fatalf("save snapshot 2: %v", err)
	}

	newSalt := []byte("new-salt-0123456")
	n, err := st.RotateKey(newSalt, testKDFParams, func(snap Snapshot) ([]byte, []byte, int, error) {
		if string(snap.Nonce) != "nonce1" && string(snap.Nonce) != "nonce2" {
			t.Fatalf("unexpected snapshot passed to reencrypt: %+v", snap)
		}
		return append(snap.Nonce, '-', 'r'), append(snap.Ciphertext, '-', 'r'), 1, nil
	})
	if err != nil {
		t.Fatalf("rotate key: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 snapshots rotated, got %d", n)
	}

	gotSalt, gotParams, err := st.CurrentSalt()
	if err != nil {
		t.Fatalf("current salt: %v", err)
	}
	if gotParams != testKDFParams {
		t.Fatalf("params not updated: got %+v, want %+v", gotParams, testKDFParams)
	}
	if string(gotSalt) != string(newSalt) {
		t.Fatalf("salt not updated: got %q, want %q", gotSalt, newSalt)
	}
	if string(gotSalt) == string(oldSalt) {
		t.Fatalf("salt unexpectedly unchanged")
	}

	snaps, err := st.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	for _, meta := range snaps {
		snap, err := st.GetSnapshot(meta.ID)
		if err != nil {
			t.Fatalf("get snapshot %d: %v", meta.ID, err)
		}
		if string(snap.Nonce) != "nonce1-r" && string(snap.Nonce) != "nonce2-r" {
			t.Fatalf("snapshot %d not re-encrypted: nonce=%q", snap.ID, snap.Nonce)
		}
		if snap.Format != 1 {
			t.Fatalf("snapshot %d format not updated: got %d, want 1", snap.ID, snap.Format)
		}
	}
}

func TestRotateKeyRollsBackOnError(t *testing.T) {
	st := openTestStore(t)

	if _, _, err := st.EnsureSalt(func() ([]byte, error) { return []byte("old-salt-0123456"), nil }, testKDFParams); err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", 0, []byte("nonce1"), []byte("cipher1")); err != nil {
		t.Fatalf("save snapshot 1: %v", err)
	}
	if err := st.SaveSnapshot("proj", "prd", 0, []byte("nonce2"), []byte("cipher2")); err != nil {
		t.Fatalf("save snapshot 2: %v", err)
	}

	calls := 0
	wantErr := errors.New("boom")
	_, err := st.RotateKey([]byte("new-salt-0123456"), testKDFParams, func(snap Snapshot) ([]byte, []byte, int, error) {
		calls++
		if calls == 2 {
			return nil, nil, 0, wantErr
		}
		return append(snap.Nonce, '-', 'r'), append(snap.Ciphertext, '-', 'r'), 1, nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected wrapped %v, got %v", wantErr, err)
	}

	snaps, err := st.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	for _, meta := range snaps {
		snap, err := st.GetSnapshot(meta.ID)
		if err != nil {
			t.Fatalf("get snapshot %d: %v", meta.ID, err)
		}
		if string(snap.Nonce) != "nonce1" && string(snap.Nonce) != "nonce2" {
			t.Fatalf("snapshot %d was modified despite rollback: nonce=%q", snap.ID, snap.Nonce)
		}
	}
}

func TestEnsureSaltGeneratesOnceAndPersists(t *testing.T) {
	st := openTestStore(t)

	calls := 0
	generate := func() ([]byte, error) {
		calls++
		return []byte("generated-salt-0"), nil
	}

	first, _, err := st.EnsureSalt(generate, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt (first): %v", err)
	}
	second, _, err := st.EnsureSalt(generate, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt (second): %v", err)
	}

	if calls != 1 {
		t.Fatalf("expected generate to be called once, got %d calls", calls)
	}
	if string(first) != string(second) {
		t.Fatalf("expected same salt across calls: first=%q second=%q", first, second)
	}
}

func TestCurrentSaltErrorsWhenNoneStored(t *testing.T) {
	st := openTestStore(t)

	if _, _, err := st.CurrentSalt(); err == nil {
		t.Fatalf("expected error when no salt has been stored yet")
	}
}

func TestHasSalt(t *testing.T) {
	st := openTestStore(t)

	has, err := st.HasSalt()
	if err != nil {
		t.Fatalf("has salt (before ensure): %v", err)
	}
	if has {
		t.Fatalf("expected no salt before EnsureSalt")
	}

	if _, _, err := st.EnsureSalt(func() ([]byte, error) { return []byte("some-salt-0123456"), nil }, testKDFParams); err != nil {
		t.Fatalf("ensure salt: %v", err)
	}

	has, err = st.HasSalt()
	if err != nil {
		t.Fatalf("has salt (after ensure): %v", err)
	}
	if !has {
		t.Fatalf("expected a salt after EnsureSalt")
	}
}

func TestGetSnapshotReturnsNilWhenMissing(t *testing.T) {
	st := openTestStore(t)

	snap, err := st.GetSnapshot(12345)
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if snap != nil {
		t.Fatalf("expected nil snapshot for missing id, got %+v", snap)
	}
}

func TestLatestSnapshotReturnsNilWhenMissing(t *testing.T) {
	st := openTestStore(t)

	snap, err := st.LatestSnapshot("proj", "dev")
	if err != nil {
		t.Fatalf("latest snapshot: %v", err)
	}
	if snap != nil {
		t.Fatalf("expected nil snapshot for missing project/config, got %+v", snap)
	}
}

func TestSaveAndGetSnapshot(t *testing.T) {
	st := openTestStore(t)

	if err := st.SaveSnapshot("proj", "dev", 0, []byte("nonce1"), []byte("cipher1")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	latest, err := st.LatestSnapshot("proj", "dev")
	if err != nil {
		t.Fatalf("latest snapshot: %v", err)
	}
	if latest == nil {
		t.Fatalf("expected a snapshot, got nil")
	}
	if latest.Project != "proj" || latest.Config != "dev" {
		t.Fatalf("unexpected snapshot: %+v", latest)
	}
	if string(latest.Nonce) != "nonce1" || string(latest.Ciphertext) != "cipher1" {
		t.Fatalf("unexpected snapshot payload: %+v", latest)
	}

	byID, err := st.GetSnapshot(latest.ID)
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if byID == nil || byID.ID != latest.ID {
		t.Fatalf("expected get snapshot to return same row as latest, got %+v", byID)
	}
}

func TestLatestSnapshotTieBrokenByNewerID(t *testing.T) {
	st := openTestStore(t)

	// Two snapshots of the same config written in the same second tie on
	// taken_at (CURRENT_TIMESTAMP has 1s resolution); the higher id must win.
	ts := "2026-01-02 03:04:05"
	for _, payload := range [][2]string{{"n1", "c1"}, {"n2", "c2"}} {
		if _, err := st.db.Exec(
			`INSERT INTO snapshots (project, config, taken_at, nonce, ciphertext) VALUES (?, ?, ?, ?, ?)`,
			"proj", "dev", ts, payload[0], payload[1],
		); err != nil {
			t.Fatalf("insert snapshot: %v", err)
		}
	}

	latest, err := st.LatestSnapshot("proj", "dev")
	if err != nil {
		t.Fatalf("latest snapshot: %v", err)
	}
	if latest == nil || string(latest.Nonce) != "n2" {
		t.Fatalf("expected higher-id snapshot to win the tie, got %+v", latest)
	}

	all, err := st.ListSnapshots("proj")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(all))
	}
	if all[0].ID <= all[1].ID {
		t.Fatalf("expected newest-id-first ordering, got ids %d then %d", all[0].ID, all[1].ID)
	}
	first, err := st.GetSnapshot(all[0].ID)
	if err != nil || first == nil || string(first.Nonce) != "n2" {
		t.Fatalf("expected the first listed row to be n2, got %+v (err %v)", first, err)
	}
}

func TestListSnapshotsReturnsMetadataOnly(t *testing.T) {
	st := openTestStore(t)

	if err := st.SaveSnapshot("proj", "dev", 0, []byte("nonce"), []byte("ciphertext")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	snaps, err := st.ListSnapshots("proj")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snaps))
	}
	meta := snaps[0]
	if meta.Project != "proj" || meta.Config != "dev" {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
	if meta.ID == 0 {
		t.Fatalf("expected non-zero id, got %+v", meta)
	}

	// The full payload must still be reachable via GetSnapshot; list only
	// carries metadata.
	full, err := st.GetSnapshot(meta.ID)
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if string(full.Nonce) != "nonce" || string(full.Ciphertext) != "ciphertext" {
		t.Fatalf("unexpected payload: %+v", full)
	}
}

func TestNewestSnapshot(t *testing.T) {
	st := openTestStore(t)

	none, err := st.NewestSnapshot()
	if err != nil {
		t.Fatalf("newest snapshot on empty db: %v", err)
	}
	if none != nil {
		t.Fatalf("expected nil on an empty database, got %+v", none)
	}

	// Different project/config, same second: the higher id must win, and the
	// payload and format must come back (LatestSnapshot("", "") would match
	// neither row).
	if err := st.SaveSnapshot("proj-a", "dev", 0, []byte("n1"), []byte("c1")); err != nil {
		t.Fatalf("save first: %v", err)
	}
	if err := st.SaveSnapshot("proj-b", "prd", 1, []byte("n2"), []byte("c2")); err != nil {
		t.Fatalf("save second: %v", err)
	}
	if _, err := st.db.Exec(`UPDATE snapshots SET taken_at = '2026-01-01 00:00:00'`); err != nil {
		t.Fatalf("pin taken_at: %v", err)
	}

	got, err := st.NewestSnapshot()
	if err != nil {
		t.Fatalf("newest snapshot: %v", err)
	}
	if got == nil || got.Project != "proj-b" || got.Config != "prd" || got.Format != 1 ||
		string(got.Nonce) != "n2" || string(got.Ciphertext) != "c2" {
		t.Fatalf("expected the proj-b/prd row with its payload, got %+v", got)
	}
}

func TestListSnapshotsFiltersByProject(t *testing.T) {
	st := openTestStore(t)

	if err := st.SaveSnapshot("proj-a", "dev", 0, []byte("n1"), []byte("c1")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	if err := st.SaveSnapshot("proj-b", "dev", 0, []byte("n2"), []byte("c2")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	all, err := st.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots (all): %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 snapshots total, got %d", len(all))
	}

	filtered, err := st.ListSnapshots("proj-a")
	if err != nil {
		t.Fatalf("list snapshots (filtered): %v", err)
	}
	if len(filtered) != 1 {
		t.Fatalf("expected 1 snapshot for proj-a, got %d", len(filtered))
	}
	if filtered[0].Project != "proj-a" {
		t.Fatalf("expected snapshot for proj-a, got %+v", filtered[0])
	}
}

func TestColumnExists(t *testing.T) {
	st := openTestStore(t)

	for _, tc := range []struct {
		table, column string
		want          bool
	}{
		{"meta", "kdf_salt", true},
		{"meta", "kdf_n", true},
		{"meta", "does_not_exist", false},
		{"snapshots", "format", true},
		{"snapshots", "does_not_exist", false},
	} {
		got, err := st.columnExists(tc.table, tc.column)
		if err != nil {
			t.Fatalf("columnExists(%q, %q): %v", tc.table, tc.column, err)
		}
		if got != tc.want {
			t.Fatalf("columnExists(%q, %q) = %v, want %v", tc.table, tc.column, got, tc.want)
		}
	}
}

func TestOpenMigratesPreKDFParamsDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old-schema.db")

	// Simulate a database created before kdf_n/kdf_r/kdf_p existed: a meta
	// table with only kdf_salt, populated the way EnsureSalt used to.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	if _, err := raw.Exec(`
		CREATE TABLE meta (
			id       INTEGER PRIMARY KEY CHECK (id = 1),
			kdf_salt BLOB NOT NULL
		);
		INSERT INTO meta (id, kdf_salt) VALUES (1, ?);
	`, []byte("legacy-salt-01234")); err != nil {
		t.Fatalf("seed legacy meta row: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatalf("open store on legacy schema: %v", err)
	}
	defer st.Close()

	salt, params, err := st.CurrentSalt()
	if err != nil {
		t.Fatalf("current salt: %v", err)
	}
	if string(salt) != "legacy-salt-01234" {
		t.Fatalf("expected preserved legacy salt, got %q", salt)
	}
	want := KDFParams{N: legacyScryptN, R: legacyScryptR, P: legacyScryptP}
	if params != want {
		t.Fatalf("expected legacy scrypt defaults backfilled as %+v, got %+v", want, params)
	}
}

// TestOpenMigratesPreFormatColumnDatabase simulates a database whose
// snapshots table predates the format column, and asserts those existing rows
// are backfilled as format 0 (the legacy unbound format) so they still decrypt.
func TestOpenMigratesPreFormatColumnDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old-format.db")

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	if _, err := raw.Exec(`
		CREATE TABLE snapshots (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			project    TEXT NOT NULL,
			config     TEXT NOT NULL,
			taken_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			nonce      BLOB NOT NULL,
			ciphertext BLOB NOT NULL
		);
		INSERT INTO snapshots (project, config, nonce, ciphertext) VALUES ('proj', 'dev', 'n1', 'c1');
	`); err != nil {
		t.Fatalf("seed legacy schema: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatalf("open store on legacy schema: %v", err)
	}
	defer st.Close()

	snaps, err := st.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snaps))
	}
	legacy, err := st.GetSnapshot(snaps[0].ID)
	if err != nil || legacy == nil {
		t.Fatalf("get legacy snapshot: %v (%+v)", err, legacy)
	}
	if legacy.Format != 0 {
		t.Fatalf("expected legacy snapshot backfilled as format 0, got %d", legacy.Format)
	}
}

func TestOpenMissingDatabaseFailsWithoutCreating(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")

	_, err := Open(path)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("Open must not create the database file, stat err: %v", statErr)
	}
}

func TestCreateCreatesMissingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")

	st, err := Create(path)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	defer st.Close()

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected Create to create the database file: %v", err)
	}
}

// TestCreateNeverCreatesFileUnderLoosePermissions guards against the file
// being briefly created under the process umask (e.g. world-readable)
// before being locked down to 0600 — Create must create it at 0600 from the
// start rather than creating then chmod'ing.
func TestCreateNeverCreatesFileUnderLoosePermissions(t *testing.T) {
	old := syscall.Umask(0o002)
	defer syscall.Umask(old)

	path := filepath.Join(t.TempDir(), "perm.db")
	st, err := Create(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat db file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected db file permissions 0o600 even under a permissive umask, got %o", perm)
	}
}

func TestCreateRestrictsFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perms.db")
	st, err := Create(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat db file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected db file permissions 0o600, got %o", perm)
	}
}

func TestCreatePathWithQueryAndFragment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup?live#v1.db")

	st, err := Create(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if err := st.SaveSnapshot("proj", "dev", 0, []byte("n"), []byte("c")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	got, err := st.LatestSnapshot("proj", "dev")
	if err != nil {
		t.Fatalf("latest snapshot: %v", err)
	}
	if got == nil {
		t.Fatalf("expected a snapshot, got nil")
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected db file at %q: %v", path, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "backup")); !os.IsNotExist(err) {
		t.Fatalf("expected no truncated-path db file, got %v", err)
	}
}

func TestOpenRelativePath(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(oldwd) }()

	st, err := Create("rel.db")
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	defer st.Close()

	if err := st.SaveSnapshot("proj", "dev", 0, []byte("n"), []byte("c")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "rel.db")); err != nil {
		t.Fatalf("expected db file at relative path: %v", err)
	}
}

func TestOpenSetsBusyTimeout(t *testing.T) {
	st := openTestStore(t)

	var got int
	if err := st.db.QueryRow(`PRAGMA busy_timeout`).Scan(&got); err != nil {
		t.Fatalf("read busy_timeout: %v", err)
	}
	if got != busyTimeoutMS {
		t.Fatalf("expected busy_timeout %d, got %d", busyTimeoutMS, got)
	}
}

// TestRotateKeyWaitsForWriterLock covers rotation starting while another
// connection holds a write lock. A deferred transaction reads first, then
// upgrades to a write lock, and that upgrade fails with SQLITE_BUSY
// immediately (the busy handler is skipped to avoid deadlock). Rotation must
// take its write lock up front (BEGIN IMMEDIATE) so it waits for the other
// writer instead of failing.
func TestRotateKeyWaitsForWriterLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotate-concurrent.db")
	first, err := Create(path)
	if err != nil {
		t.Fatalf("open first store: %v", err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatalf("open second store: %v", err)
	}
	defer second.Close()

	if _, _, err := first.EnsureSalt(func() ([]byte, error) { return []byte("old-salt-0123456"), nil }, testKDFParams); err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	if err := first.SaveSnapshot("proj", "dev", 0, []byte("nonce1"), []byte("cipher1")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	// Hold the write lock on the first connection with an uncommitted insert.
	tx, err := first.db.Begin()
	if err != nil {
		t.Fatalf("begin transaction: %v", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO snapshots (project, config, nonce, ciphertext) VALUES ('proj', 'prd', 'n2', 'c2')`,
	); err != nil {
		tx.Rollback()
		t.Fatalf("insert while holding write lock: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := second.RotateKey([]byte("new-salt-0123456"), testKDFParams, func(snap Snapshot) ([]byte, []byte, int, error) {
			return append(snap.Nonce, '-', 'r'), append(snap.Ciphertext, '-', 'r'), 1, nil
		})
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("expected rotation to wait for the writer lock, got early return: %v", err)
	case <-time.After(250 * time.Millisecond):
	}

	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("rotation after lock released: %v", err)
		}
	case <-time.After(busyTimeoutMS * time.Millisecond):
		t.Fatalf("rotation did not complete after the lock was released")
	}
}

// TestConcurrentWriteWaitsForLock covers an overlapping run (e.g. cron
// firing while the previous backup is still writing): with SQLite's default
// busy handler the second writer fails immediately with SQLITE_BUSY, so Open
// must set a busy timeout and let it wait for the first writer to commit.
func TestConcurrentWriteWaitsForLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.db")
	first, err := Create(path)
	if err != nil {
		t.Fatalf("create first store: %v", err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatalf("open second store: %v", err)
	}
	defer second.Close()

	// Hold the write lock with an uncommitted transaction.
	tx, err := first.db.Begin()
	if err != nil {
		t.Fatalf("begin transaction: %v", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO snapshots (project, config, nonce, ciphertext) VALUES ('proj', 'dev', 'n1', 'c1')`,
	); err != nil {
		tx.Rollback()
		t.Fatalf("insert while holding write lock: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- second.SaveSnapshot("proj", "prd", 0, []byte("n2"), []byte("c2"))
	}()

	select {
	case err := <-done:
		t.Fatalf("expected concurrent write to wait for the lock, got early return: %v", err)
	case <-time.After(250 * time.Millisecond):
	}

	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("concurrent write after lock released: %v", err)
		}
	case <-time.After(busyTimeoutMS * time.Millisecond):
		t.Fatalf("concurrent write did not complete after the lock was released")
	}

	snaps, err := second.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("expected both snapshots to be present, got %d", len(snaps))
	}
}
