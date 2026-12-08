// Package store persists encrypted secret snapshots in SQLite. Callers are
// responsible for encryption/decryption; this package only ever sees
// ciphertext.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound reports that the database file passed to Open does not exist.
// Read-only commands check for it so a mistyped --db fails instead of
// silently creating an empty database and reporting no snapshots.
var ErrNotFound = errors.New("database not found")

type Snapshot struct {
	ID         int64
	Project    string
	Config     string
	TakenAt    time.Time
	Nonce      []byte
	Ciphertext []byte
	Format     int
}

type Store struct {
	db *sql.DB
}

// KDFParams holds the scrypt work-factor parameters a database's KDF salt
// was created with. Store persists these alongside the salt but has no
// opinion on what they mean cryptographically - that's internal/crypto's
// job.
type KDFParams struct {
	N, R, P int
}

// legacyScryptN, legacyScryptR, legacyScryptP are the scrypt parameters
// hardcoded before the kdf_n/kdf_r/kdf_p columns existed, used as those
// columns' DEFAULT in both the CREATE TABLE and the ALTER TABLE backfill
// below, so a database created before those columns existed (and thus
// derived its key under these values) keeps re-deriving correctly without
// requiring a rotate.
const (
	legacyScryptN = 32768
	legacyScryptR = 8
	legacyScryptP = 1
)

// busyTimeoutMS is how long SQLite waits for a lock held by another
// process/connection before giving up with SQLITE_BUSY. SQLite's default
// is 0, i.e. fail immediately, which would turn an overlapping cron run
// (or a rotate started while a backup is still writing) into a
// "database is locked" error rather than a short, silent wait.
const busyTimeoutMS = 5000

// Open opens an existing SQLite database at path, ensures its schema exists,
// and locks the file down to owner-only permissions. It returns an error
// wrapping ErrNotFound when the file does not exist, so read-only callers
// don't create an empty database by accident.
func Open(path string) (*Store, error) {
	return open(path, false)
}

// Create opens the SQLite database at path, creating it if necessary. Only
// commands that write new snapshots (backup) should use it; read-only
// commands must use Open so a mistyped path fails instead of creating an
// empty database.
func Create(path string) (*Store, error) {
	return open(path, true)
}

func open(path string, create bool) (*Store, error) {
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	// Pre-create (or verify) the file at 0600 before sql.Open/migrate ever
	// touches it, so a fresh database is never briefly created under the
	// process umask (e.g. world-readable) before permissions are locked
	// down.
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if !create && errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("restrict database permissions: %w", err)
	}

	// busy_timeout makes a writer contending for the lock wait for the
	// current holder instead of failing immediately. Applied per-connection
	// by the driver, so every connection in the pool gets it.
	//
	// _txlock=immediate makes explicit transactions take their write lock
	// when they begin rather than on first write. A deferred transaction
	// that reads and then writes can hit SQLITE_BUSY on the read-to-write
	// upgrade without consulting busy_timeout (SQLite skips the handler
	// there to avoid deadlock), which would make RotateKey fail immediately
	// if another connection is writing. BEGIN IMMEDIATE waits instead.
	//
	// The DSN is built as a file: URI so a path containing '?' or '#' is
	// passed through (percent-encoded) rather than being parsed by the
	// driver as a query or fragment, which would open a different file from
	// the one pre-created and chmod'd above. The path is made absolute first
	// since the parser treats a relative file:// path as an (invalid)
	// authority.
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	uri := &url.URL{Scheme: "file", Path: abs}
	uri.RawQuery = fmt.Sprintf("_txlock=immediate&_pragma=busy_timeout(%d)", busyTimeoutMS)
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS meta (
			id       INTEGER PRIMARY KEY CHECK (id = 1),
			kdf_salt BLOB NOT NULL,
			kdf_n    INTEGER NOT NULL DEFAULT %d,
			kdf_r    INTEGER NOT NULL DEFAULT %d,
			kdf_p    INTEGER NOT NULL DEFAULT %d
		);
		CREATE TABLE IF NOT EXISTS snapshots (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			project    TEXT NOT NULL,
			config     TEXT NOT NULL,
			taken_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			nonce      BLOB NOT NULL,
			ciphertext BLOB NOT NULL,
			format     INTEGER NOT NULL DEFAULT 0
		);
		CREATE INDEX IF NOT EXISTS idx_snapshots_project_config
			ON snapshots(project, config, taken_at);
	`, legacyScryptN, legacyScryptR, legacyScryptP))
	if err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	// Databases created before kdf_n/kdf_r/kdf_p existed have a meta table
	// without them; CREATE TABLE IF NOT EXISTS above is a no-op there, so
	// add the columns explicitly. The DEFAULT above matches the scrypt
	// parameters those older databases were actually created with (the
	// value hardcoded before these columns existed), so existing keys keep
	// re-deriving correctly.
	if err := s.addMissingKDFColumns(); err != nil {
		return err
	}
	return s.addMissingSnapshotFormatColumn()
}

// columnExists reports whether table has a column named name. The table and
// name are compile-time constants at every call site, so interpolating them
// into the PRAGMA (which cannot be parameterized) is safe.
func (s *Store) columnExists(table, name string) (bool, error) {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, fmt.Errorf("inspect %s schema: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var colName, ctype string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &colName, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, fmt.Errorf("read %s schema: %w", table, err)
		}
		if colName == name {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("iterate %s schema: %w", table, err)
	}
	return false, nil
}

func (s *Store) addMissingKDFColumns() error {
	for _, col := range []struct{ name, ddl string }{
		{"kdf_n", fmt.Sprintf(`ALTER TABLE meta ADD COLUMN kdf_n INTEGER NOT NULL DEFAULT %d`, legacyScryptN)},
		{"kdf_r", fmt.Sprintf(`ALTER TABLE meta ADD COLUMN kdf_r INTEGER NOT NULL DEFAULT %d`, legacyScryptR)},
		{"kdf_p", fmt.Sprintf(`ALTER TABLE meta ADD COLUMN kdf_p INTEGER NOT NULL DEFAULT %d`, legacyScryptP)},
	} {
		have, err := s.columnExists("meta", col.name)
		if err != nil {
			return err
		}
		if have {
			continue
		}
		if _, err := s.db.Exec(col.ddl); err != nil {
			return fmt.Errorf("add %s column: %w", col.name, err)
		}
	}
	return nil
}

// addMissingSnapshotFormatColumn adds the snapshots.format column to a
// database created before it existed. The DEFAULT 0 means pre-existing rows
// — which were written before AAD binding — are tagged as the legacy
// unbound format, so decryption still passes nil associated data for them.
func (s *Store) addMissingSnapshotFormatColumn() error {
	have, err := s.columnExists("snapshots", "format")
	if err != nil {
		return err
	}
	if have {
		return nil
	}
	if _, err := s.db.Exec(`ALTER TABLE snapshots ADD COLUMN format INTEGER NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("add format column: %w", err)
	}
	return nil
}

// readSalt returns the database's stored KDF salt and parameters, or
// sql.ErrNoRows if none has been stored yet.
func (s *Store) readSalt() ([]byte, KDFParams, error) {
	var salt []byte
	var params KDFParams
	err := s.db.QueryRow(`SELECT kdf_salt, kdf_n, kdf_r, kdf_p FROM meta WHERE id = 1`).
		Scan(&salt, &params.N, &params.R, &params.P)
	if err != nil {
		return nil, KDFParams{}, err
	}
	return salt, params, nil
}

// EnsureSalt returns the database's KDF salt and the parameters it was
// derived under, generating and persisting a new salt under defaultParams
// on first use so every subsequent run derives the same key from a given
// passphrase.
func (s *Store) EnsureSalt(generate func() ([]byte, error), defaultParams KDFParams) ([]byte, KDFParams, error) {
	salt, params, err := s.readSalt()
	if err == nil {
		return salt, params, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, KDFParams{}, fmt.Errorf("read kdf salt: %w", err)
	}
	salt, err = generate()
	if err != nil {
		return nil, KDFParams{}, err
	}
	if _, err := s.db.Exec(
		`INSERT INTO meta (id, kdf_salt, kdf_n, kdf_r, kdf_p) VALUES (1, ?, ?, ?, ?)`,
		salt, defaultParams.N, defaultParams.R, defaultParams.P,
	); err != nil {
		return nil, KDFParams{}, fmt.Errorf("store kdf salt: %w", err)
	}
	return salt, defaultParams, nil
}

// HasSalt reports whether the database already has a KDF salt (i.e. a
// passphrase has already been set), which callers use to decide whether a
// passphrase is being created or merely re-entered.
func (s *Store) HasSalt() (bool, error) {
	_, _, err := s.readSalt()
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read kdf salt: %w", err)
	}
	return true, nil
}

// CurrentSalt returns the database's KDF salt and parameters, or an error if
// none has been stored yet (i.e. backup has never run against this
// database).
func (s *Store) CurrentSalt() ([]byte, KDFParams, error) {
	salt, params, err := s.readSalt()
	if errors.Is(err, sql.ErrNoRows) {
		return nil, KDFParams{}, fmt.Errorf("no backups exist yet; nothing to rotate")
	}
	if err != nil {
		return nil, KDFParams{}, fmt.Errorf("read kdf salt: %w", err)
	}
	return salt, params, nil
}

// RotateKey re-encrypts every snapshot and replaces the stored KDF salt and
// parameters inside a single transaction: either every row and the salt
// update succeed, or none of them do. reencrypt is called once per snapshot
// and must return the new nonce/ciphertext for newSalt's key plus the format
// flag that describes how the new ciphertext is bound.
func (s *Store) RotateKey(newSalt []byte, newParams KDFParams, reencrypt func(Snapshot) (nonce, ciphertext []byte, format int, err error)) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin rotation: %w", err)
	}

	rows, err := tx.Query(`SELECT id, project, config, taken_at, nonce, ciphertext, format FROM snapshots`)
	if err != nil {
		tx.Rollback()
		return 0, fmt.Errorf("read snapshots: %w", err)
	}
	var snaps []Snapshot
	for rows.Next() {
		var snap Snapshot
		if err := rows.Scan(&snap.ID, &snap.Project, &snap.Config, &snap.TakenAt, &snap.Nonce, &snap.Ciphertext, &snap.Format); err != nil {
			rows.Close()
			tx.Rollback()
			return 0, fmt.Errorf("read snapshot row: %w", err)
		}
		snaps = append(snaps, snap)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		tx.Rollback()
		return 0, fmt.Errorf("iterate snapshots: %w", err)
	}
	rows.Close()

	for _, snap := range snaps {
		nonce, ciphertext, format, err := reencrypt(snap)
		if err != nil {
			tx.Rollback()
			return 0, fmt.Errorf("rotate snapshot %d (%s/%s): %w", snap.ID, snap.Project, snap.Config, err)
		}
		if _, err := tx.Exec(`UPDATE snapshots SET nonce = ?, ciphertext = ?, format = ? WHERE id = ?`, nonce, ciphertext, format, snap.ID); err != nil {
			tx.Rollback()
			return 0, fmt.Errorf("update snapshot %d: %w", snap.ID, err)
		}
	}

	if _, err := tx.Exec(
		`UPDATE meta SET kdf_salt = ?, kdf_n = ?, kdf_r = ?, kdf_p = ? WHERE id = 1`,
		newSalt, newParams.N, newParams.R, newParams.P,
	); err != nil {
		tx.Rollback()
		return 0, fmt.Errorf("update kdf salt: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit rotation: %w", err)
	}
	return len(snaps), nil
}

// SaveSnapshot inserts a new encrypted snapshot row for project/config with
// the given on-disk format flag.
func (s *Store) SaveSnapshot(project, config string, format int, nonce, ciphertext []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO snapshots (project, config, format, nonce, ciphertext) VALUES (?, ?, ?, ?, ?)`,
		project, config, format, nonce, ciphertext,
	)
	if err != nil {
		return fmt.Errorf("save snapshot for %s/%s: %w", project, config, err)
	}
	return nil
}

// LatestSnapshot returns the most recent snapshot for project/config, or nil
// if none exists.
func (s *Store) LatestSnapshot(project, config string) (*Snapshot, error) {
	row := s.db.QueryRow(`
		SELECT id, project, config, taken_at, nonce, ciphertext, format
		FROM snapshots
		WHERE project = ? AND config = ?
		ORDER BY taken_at DESC, id DESC
		LIMIT 1`, project, config)
	return scanSnapshot(row)
}

// GetSnapshot returns the snapshot with the given id, or nil if none exists.
func (s *Store) GetSnapshot(id int64) (*Snapshot, error) {
	row := s.db.QueryRow(`
		SELECT id, project, config, taken_at, nonce, ciphertext, format
		FROM snapshots
		WHERE id = ?`, id)
	return scanSnapshot(row)
}

func scanSnapshot(row *sql.Row) (*Snapshot, error) {
	var snap Snapshot
	err := row.Scan(&snap.ID, &snap.Project, &snap.Config, &snap.TakenAt, &snap.Nonce, &snap.Ciphertext, &snap.Format)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read snapshot: %w", err)
	}
	return &snap, nil
}

// SnapshotMeta is the non-secret portion of a Snapshot: the fields needed to
// list snapshots without pulling encrypted payloads into memory.
type SnapshotMeta struct {
	ID      int64
	Project string
	Config  string
	TakenAt time.Time
}

// ListSnapshots returns snapshot metadata newest-first, optionally filtered
// to a single project. It deliberately omits nonce/ciphertext/format so
// listing a large database doesn't load every encrypted payload into memory;
// use GetSnapshot, LatestSnapshot or NewestSnapshot for a payload.
func (s *Store) ListSnapshots(project string) ([]SnapshotMeta, error) {
	var rows *sql.Rows
	var err error
	if project == "" {
		rows, err = s.db.Query(`
			SELECT id, project, config, taken_at
			FROM snapshots ORDER BY taken_at DESC, id DESC`)
	} else {
		rows, err = s.db.Query(`
			SELECT id, project, config, taken_at
			FROM snapshots WHERE project = ? ORDER BY taken_at DESC, id DESC`, project)
	}
	if err != nil {
		return nil, fmt.Errorf("list snapshots: %w", err)
	}
	defer rows.Close()

	var snaps []SnapshotMeta
	for rows.Next() {
		var snap SnapshotMeta
		if err := rows.Scan(&snap.ID, &snap.Project, &snap.Config, &snap.TakenAt); err != nil {
			return nil, fmt.Errorf("read snapshot row: %w", err)
		}
		snaps = append(snaps, snap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate snapshots: %w", err)
	}
	return snaps, nil
}

// NewestSnapshot returns the most recent snapshot across all projects and
// configs, with its payload, or nil if the database has none. Callers that
// only need to trial-decrypt one row use this instead of listing everything.
func (s *Store) NewestSnapshot() (*Snapshot, error) {
	row := s.db.QueryRow(`
		SELECT id, project, config, taken_at, nonce, ciphertext, format
		FROM snapshots
		ORDER BY taken_at DESC, id DESC
		LIMIT 1`)
	return scanSnapshot(row)
}
