package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/johndotmcgann/doppler-backup/internal/crypto"
	"github.com/johndotmcgann/doppler-backup/internal/doppler"
	"github.com/johndotmcgann/doppler-backup/internal/store"
)

// Version is set at build time via -ldflags "-X main.Version=<git tag>".
var Version = "dev"

// minPassphraseLength is the floor enforced on passphrases used to encrypt
// new data (backup, rotate's new passphrase). This passphrase is fed
// directly into scrypt and protects a static SQLite file that an attacker
// with a copy can brute-force fully offline, with no rate limiting or
// lockout — a materially worse threat model than an online login password
// (which is what NIST 800-63B's 8-character floor is calibrated for), so a
// longer floor is warranted here. Per current guidance, length rather than
// character-class complexity is what matters for resisting offline
// brute-force, so no uppercase/digit/symbol rules are enforced. This floor
// works alongside crypto.DefaultParams' scrypt N=1<<17, which adds
// per-guess cost on top of it.
const minPassphraseLength = 12

// validatePassphraseStrength enforces minPassphraseLength on passphrases
// that will be used to encrypt new data. It is deliberately not applied to
// passphrases used only to decrypt existing data, since a database may
// have been created before this floor existed.
func validatePassphraseStrength(pass string) error {
	n := utf8.RuneCountInString(pass)
	if n < minPassphraseLength {
		return fmt.Errorf(
			"passphrase must be at least %d characters (got %d) — length, not complexity, "+
				"is what protects against offline brute force; use a long random passphrase "+
				"from a password manager, or a multi-word Diceware-style phrase",
			minPassphraseLength, n)
	}
	return nil
}

// errPassphraseRequired reports that no passphrase was given and stdin
// isn't a terminal to prompt on, so the caller must pass flagName
// explicitly (e.g. for cron/unattended use).
func errPassphraseRequired(flagName string) error {
	return fmt.Errorf(
		"no passphrase given and stdin is not a terminal (e.g. running under cron): "+
			"pass %s explicitly for unattended use", flagName)
}

// dopplerClient is the subset of *doppler.Client used by the run* functions
// below. It exists so tests can substitute a fake implementation instead of
// shelling out to the real doppler CLI.
type dopplerClient interface {
	ListProjects() ([]doppler.Project, error)
	ListConfigs(project string) ([]doppler.Config, error)
	DownloadSecrets(project, config string) (map[string]string, error)
	UploadSecrets(project, config, path string) error
	Version() (string, error)
}

// checkDopplerVersion verifies the doppler CLI on PATH meets
// doppler.MinVersion before backup/restore does any other work, so a
// too-old CLI fails fast with a clear message instead of a confusing
// JSON-parse error later.
func checkDopplerVersion(client dopplerClient) error {
	v, err := client.Version()
	if err != nil {
		return err
	}
	return doppler.CheckMinVersion(v)
}

func main() {
	var dbPath string
	root := &cobra.Command{
		Use:           "doppler-backup",
		Short:         "Emergency backup/restore for Doppler secrets, snapshotted to an encrypted local SQLite database",
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&dbPath, "db", "./doppler-backup.db", "path to the SQLite backup database")

	root.AddCommand(newBackupCmd(&dbPath), newRestoreCmd(&dbPath), newListCmd(&dbPath), newRotateCmd(&dbPath))

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// noopValidate accepts any passphrase, used for passphrases that only
// decrypt existing data (see resolvePassphrase).
func noopValidate(string) error { return nil }

// resolveWithPrompt returns flagValue, after validate, if set. Otherwise,
// if stdin is a terminal, it prompts interactively without echoing input,
// rejects a blank entry, and validates the result too. If stdin isn't a
// terminal (e.g. cron) and no flag was given, it errors rather than
// prompting. If confirmLabel is non-empty, prompting asks a second time
// under that label and requires the two entries to match, guarding against
// a typo locking the database; this only applies to the prompt path, since
// a flag value has no separate confirmation to compare against.
func resolveWithPrompt(flagValue, promptLabel, flagName string, validate func(string) error, confirmLabel string) (string, error) {
	if flagValue != "" {
		if err := validate(flagValue); err != nil {
			return "", err
		}
		return flagValue, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errPassphraseRequired(flagName)
	}
	pass, err := readPassword(promptLabel)
	if err != nil {
		return "", err
	}
	if pass == "" {
		return "", fmt.Errorf("passphrase must not be blank")
	}
	if err := validate(pass); err != nil {
		return "", err
	}
	if confirmLabel == "" {
		return pass, nil
	}
	confirm, err := readPassword(confirmLabel)
	if err != nil {
		return "", err
	}
	if pass != confirm {
		return "", fmt.Errorf("passphrases do not match")
	}
	return pass, nil
}

// resolvePassphrase resolves a passphrase used only to decrypt existing
// data. It deliberately does not enforce minPassphraseLength, because the
// database may have been created under a shorter passphrase before length
// enforcement existed.
func resolvePassphrase(flagValue, promptLabel, flagName string) (string, error) {
	return resolveWithPrompt(flagValue, promptLabel, flagName, noopValidate, "")
}

// resolveEncryptPassphrase behaves like resolvePassphrase, but is used for
// passphrases that will encrypt new data (backup), so it additionally
// enforces minPassphraseLength on both the flag and the prompt path. When
// confirmLabel is non-empty the interactive prompt asks twice, so a typo on
// first use can't quietly become the database's passphrase.
func resolveEncryptPassphrase(flagValue, promptLabel, flagName, confirmLabel string) (string, error) {
	return resolveWithPrompt(flagValue, promptLabel, flagName, validatePassphraseStrength, confirmLabel)
}

// resolveNewPassphrase behaves like resolveEncryptPassphrase, except when
// prompting interactively it asks for the new passphrase twice and requires
// the two entries to match, guarding against a typo locking the database.
func resolveNewPassphrase(flagValue string) (string, error) {
	return resolveWithPrompt(flagValue, "New passphrase", "--new-passphrase", validatePassphraseStrength, "Confirm new passphrase")
}

// readPassword prompts label on stderr and reads a line from stdin without
// echoing it back to the terminal.
func readPassword(label string) (string, error) {
	fmt.Fprintf(os.Stderr, "%s: ", label)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	return string(b), nil
}

func newBackupCmd(dbPath *string) *cobra.Command {
	var project, passphrase string
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Snapshot secrets for all projects (or one, with --project) into the backup database",
		RunE: func(cmd *cobra.Command, args []string) error {
			confirmLabel := ""
			if passphrase == "" {
				firstUse, err := isFirstUse(*dbPath)
				if err != nil {
					return err
				}
				if firstUse {
					confirmLabel = "Confirm passphrase"
				}
			}
			pass, err := resolveEncryptPassphrase(passphrase, "Passphrase", "--passphrase", confirmLabel)
			if err != nil {
				return err
			}
			return runBackup(*dbPath, project, pass)
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "limit backup to a single project (default: all projects)")
	cmd.Flags().StringVar(&passphrase, "passphrase", "", "passphrase used to encrypt secrets at rest — required (min 12 characters); prompts interactively if omitted, or pass this flag explicitly for non-interactive/cron use")
	return cmd
}

// isFirstUse reports whether the backup database at dbPath has no KDF salt
// yet, meaning the next backup run is choosing the database's passphrase
// rather than verifying it. It's consulted only on the interactive prompt
// path to decide whether to ask for the passphrase twice.
func isFirstUse(dbPath string) (bool, error) {
	st, err := store.Open(dbPath)
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer st.Close()
	hasSalt, err := st.HasSalt()
	if err != nil {
		return false, err
	}
	return !hasSalt, nil
}

func runBackup(dbPath, project, passphrase string) error {
	return runBackupWithClient(doppler.NewClient(), dbPath, project, passphrase)
}

// openStoreAndKey opens the backup database at dbPath and derives the
// AES key for passphrase from its (ensuring-if-absent) KDF salt. When create
// is true a missing database is created (backup); otherwise a missing
// database is an error (restore), so a mistyped --db can't silently become a
// fresh empty database. On error the store is closed before returning.
func openStoreAndKey(dbPath, passphrase string, create bool) (*store.Store, []byte, error) {
	var st *store.Store
	var err error
	if create {
		st, err = store.Create(dbPath)
	} else {
		st, err = store.Open(dbPath)
	}
	if err != nil {
		return nil, nil, err
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, store.KDFParams(crypto.DefaultParams()))
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	key, err := crypto.DeriveKey(passphrase, salt, crypto.Params(params))
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	return st, key, nil
}

// snapshotFormatAAD is the on-disk format flag for snapshots whose
// ciphertext is AAD-bound to their project/config. Format 0 — the historical
// default, backfilled onto rows written before this schema — is the legacy
// unbound format with no associated data.
const snapshotFormatAAD = 1

// snapshotAAD returns the additional authenticated data binding a snapshot's
// ciphertext to its project and config, so a row can't be swapped between
// configs and still decrypt on restore. project and config are joined with a
// NUL byte, which a valid Doppler name never contains.
func snapshotAAD(project, config string) []byte {
	return []byte(project + "\x00" + config)
}

// snapshotAADFor returns the associated data a stored snapshot was encrypted
// under: project/config for AAD-bound (snapshotFormatAAD) rows, nil for the
// legacy unbound format.
func snapshotAADFor(snap store.Snapshot) []byte {
	if snap.Format == snapshotFormatAAD {
		return snapshotAAD(snap.Project, snap.Config)
	}
	return nil
}

func runBackupWithClient(client dopplerClient, dbPath, project, passphrase string) error {
	if err := checkDopplerVersion(client); err != nil {
		return err
	}

	st, key, err := openStoreAndKey(dbPath, passphrase, true)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := verifyPassphraseKey(st, key, dbPath); err != nil {
		return err
	}

	var projects []doppler.Project
	if project != "" {
		projects = []doppler.Project{{Name: project}}
	} else {
		projects, err = client.ListProjects()
		if err != nil {
			return err
		}
	}

	var snapshotted, failed int
	for _, p := range projects {
		configs, err := client.ListConfigs(p.Name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skipping project %s: %v\n", p.Name, err)
			failed++
			continue
		}
		for _, c := range configs {
			if err := backupOne(st, client, key, p.Name, c.Name); err != nil {
				fmt.Fprintf(os.Stderr, "skipping %s/%s: %v\n", p.Name, c.Name, err)
				failed++
				continue
			}
			fmt.Printf("backed up %s/%s\n", p.Name, c.Name)
			snapshotted++
		}
	}

	fmt.Printf("done: %d config(s) backed up, %d failed\n", snapshotted, failed)
	if failed > 0 && snapshotted == 0 {
		return fmt.Errorf("all backups failed")
	}
	return nil
}

// verifyPassphraseKey trial-decrypts the most recent snapshot, if any, to
// confirm key was derived from the database's real passphrase. Without this,
// a backup run under a changed or mistyped passphrase would re-derive a key
// from the existing salt and silently write snapshots that can never be
// decrypted, reporting success.
//
// A decrypt failure means either the passphrase is wrong for this database or
// the newest snapshot row is corrupt; both look identical to GCM, so the
// caller gets an actionable error. If the newest row is corrupt, restore the
// database from a .bak-* copy (rotate creates these) or remove the corrupted
// snapshot so backups can proceed.
func verifyPassphraseKey(st *store.Store, key []byte, dbPath string) error {
	snap, err := st.NewestSnapshot()
	if err != nil {
		return err
	}
	if snap == nil {
		return nil
	}
	if _, err := crypto.Decrypt(key, snap.Nonce, snap.Ciphertext, snapshotAADFor(*snap)); err != nil {
		return fmt.Errorf("passphrase does not match database %s, or newest snapshot is corrupt (restore from a .bak-* copy): %w", dbPath, err)
	}
	return nil
}

func backupOne(st *store.Store, client dopplerClient, key []byte, project, config string) error {
	secrets, err := client.DownloadSecrets(project, config)
	if err != nil {
		return err
	}
	plaintext, err := json.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("encode secrets: %w", err)
	}
	nonce, ciphertext, err := crypto.Encrypt(key, plaintext, snapshotAAD(project, config))
	if err != nil {
		return err
	}
	return st.SaveSnapshot(project, config, snapshotFormatAAD, nonce, ciphertext)
}

func newRestoreCmd(dbPath *string) *cobra.Command {
	var project, config, passphrase string
	var snapshotID int64
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Restore a project/config's secrets from the most recent (or a specific) snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			pass, err := resolvePassphrase(passphrase, "Passphrase", "--passphrase")
			if err != nil {
				return err
			}
			return runRestore(*dbPath, project, config, pass, snapshotID)
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project to restore into (required)")
	cmd.Flags().StringVar(&config, "config", "", "config to restore into (required)")
	cmd.Flags().StringVar(&passphrase, "passphrase", "", "passphrase used to decrypt the snapshot — required; prompts interactively if omitted, or pass this flag explicitly for non-interactive/cron use")
	cmd.Flags().Int64Var(&snapshotID, "snapshot", 0, "specific snapshot id to restore (default: latest for project/config)")
	// MarkFlagRequired only errors when the named flag doesn't exist, a
	// programmer error that TestRequiredFlagsEnforced would catch.
	_ = cmd.MarkFlagRequired("project")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}

func runRestore(dbPath, project, config, passphrase string, snapshotID int64) error {
	return runRestoreWithClient(doppler.NewClient(), dbPath, project, config, passphrase, snapshotID)
}

// plaintextTempDir returns a memory-backed directory (tmpfs) for the
// decrypted-secrets temp file used by restore, so the plaintext never
// touches disk. Falls back to the OS default temp dir (which may or may
// not be tmpfs) when none is available.
func plaintextTempDir() string {
	if info, err := os.Stat("/dev/shm"); err == nil && info.IsDir() {
		return "/dev/shm"
	}
	return ""
}

// createPlaintextTemp creates the decrypted-secrets temp file in dir,
// preferring the memory-backed directory from plaintextTempDir. A tmpfs
// that exists can still be unusable — read-only, full, or mounted with
// restrictive permissions in a container or CI sandbox — so if creating
// there fails we retry once against the OS default temp dir instead of
// aborting the restore over a plaintext-location preference.
func createPlaintextTemp(dir string) (*os.File, error) {
	f, err := os.CreateTemp(dir, "doppler-backup-*.json")
	if err != nil && dir != "" {
		fmt.Fprintf(os.Stderr, "warning: /dev/shm unusable (%v); writing decrypted secrets to %s\n", err, os.TempDir())
		return os.CreateTemp("", "doppler-backup-*.json")
	}
	return f, err
}

func runRestoreWithClient(client dopplerClient, dbPath, project, config, passphrase string, snapshotID int64) error {
	if err := checkDopplerVersion(client); err != nil {
		return err
	}

	st, key, err := openStoreAndKey(dbPath, passphrase, false)
	if err != nil {
		return err
	}
	defer st.Close()

	var snap *store.Snapshot
	if snapshotID != 0 {
		snap, err = st.GetSnapshot(snapshotID)
	} else {
		snap, err = st.LatestSnapshot(project, config)
	}
	if err != nil {
		return err
	}
	if snap == nil {
		return fmt.Errorf("no snapshot found for %s/%s", project, config)
	}

	plaintext, err := crypto.Decrypt(key, snap.Nonce, snap.Ciphertext, snapshotAADFor(*snap))
	if err != nil {
		return err
	}

	tmp, err := createPlaintextTemp(plaintextTempDir())
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	defer removePlaintext(tmp.Name())

	// Best-effort cleanup on common termination signals (SIGINT/SIGTERM from
	// Ctrl-C or service managers, SIGHUP from a dropped SSH session): deferred
	// cleanup above doesn't run if the process is killed mid-restore, leaving
	// decrypted secrets on disk. This narrows that window but can't catch
	// SIGKILL.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			removePlaintext(tmp.Name())
			os.Exit(1)
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(sigCh)
		close(done)
	}()

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("restrict temp file permissions: %w", err)
	}
	if _, err := tmp.Write(plaintext); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := client.UploadSecrets(project, config, tmp.Name()); err != nil {
		return err
	}

	fmt.Printf("restored snapshot %d (%s) into %s/%s\n", snap.ID, snap.TakenAt.Format("2006-01-02 15:04:05"), project, config)
	return nil
}

func newListCmd(dbPath *string) *cobra.Command {
	var project string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List stored snapshots",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runList(*dbPath, project)
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "limit to a single project")
	return cmd
}

func runList(dbPath, project string) error {
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	snaps, err := st.ListSnapshots(project)
	if err != nil {
		return err
	}
	if len(snaps) == 0 {
		fmt.Println("no snapshots found")
		return nil
	}
	fmt.Printf("%-6s %-30s %-15s %s\n", "ID", "PROJECT", "CONFIG", "TAKEN AT (UTC)")
	for _, s := range snaps {
		fmt.Printf("%-6d %-30s %-15s %s\n", s.ID, s.Project, s.Config, s.TakenAt.Format("2006-01-02 15:04:05"))
	}
	return nil
}

func newRotateCmd(dbPath *string) *cobra.Command {
	var oldPassphrase, newPassphrase string
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Re-encrypt every snapshot under a new passphrase, invalidating the old one",
		RunE: func(cmd *cobra.Command, args []string) error {
			oldPass, err := resolvePassphrase(oldPassphrase, "Current passphrase", "--old-passphrase")
			if err != nil {
				return err
			}
			newPass, err := resolveNewPassphrase(newPassphrase)
			if err != nil {
				return err
			}
			return runRotate(*dbPath, oldPass, newPass)
		},
	}
	cmd.Flags().StringVar(&oldPassphrase, "old-passphrase", "", "current passphrase used to decrypt existing snapshots — required; prompts interactively if omitted, or pass this flag explicitly for non-interactive/cron use")
	cmd.Flags().StringVar(&newPassphrase, "new-passphrase", "", "new passphrase to re-encrypt snapshots with — required (min 12 characters); prompts interactively with confirmation if omitted, or pass this flag explicitly for non-interactive/cron use")
	return cmd
}

func runRotate(dbPath, oldPassphrase, newPassphrase string) error {
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	oldSalt, oldParams, err := st.CurrentSalt()
	if err != nil {
		return err
	}
	oldKey, err := crypto.DeriveKey(oldPassphrase, oldSalt, crypto.Params(oldParams))
	if err != nil {
		return err
	}

	// Validate the old passphrase before copying the database: trial-decrypting
	// one snapshot makes a wrong --old-passphrase fail here instead of leaving a
	// stale ".bak-<ts>" full copy next to the database. Every snapshot shares
	// the same passphrase-derived key, so one successful decrypt proves the
	// passphrase is right for all of them.
	if err := verifyPassphraseKey(st, oldKey, dbPath); err != nil {
		return err
	}

	backupPath, err := copyFile(dbPath)
	if err != nil {
		return fmt.Errorf("back up database before rotation: %w", err)
	}

	newSalt, err := crypto.GenerateSalt()
	if err != nil {
		return err
	}
	newParams := crypto.DefaultParams()
	newKey, err := crypto.DeriveKey(newPassphrase, newSalt, newParams)
	if err != nil {
		return err
	}

	n, err := st.RotateKey(newSalt, store.KDFParams(newParams), func(snap store.Snapshot) (nonce, ciphertext []byte, format int, err error) {
		plaintext, err := crypto.Decrypt(oldKey, snap.Nonce, snap.Ciphertext, snapshotAADFor(snap))
		if err != nil {
			return nil, nil, 0, err
		}
		nonce, ciphertext, err = crypto.Encrypt(newKey, plaintext, snapshotAAD(snap.Project, snap.Config))
		if err != nil {
			return nil, nil, 0, err
		}
		return nonce, ciphertext, snapshotFormatAAD, nil
	})
	if err != nil {
		return err
	}

	fmt.Printf("rotated %d snapshot(s); previous database preserved at %s\n", n, backupPath)
	return nil
}

// removePlaintext deletes the decrypted temp file restore wrote. A failure is
// reported on stderr rather than returned (restore has already finished, or
// is exiting on a signal), but not swallowed: decrypted secrets left on disk
// are something the user needs to know about. A file that is already gone is
// fine, since the signal handler and the deferred call can both run.
func removePlaintext(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "warning: could not remove decrypted temp file %s: %v (delete it manually)\n", path, err)
	}
}

// flushAndClose syncs f to disk and closes it, returning the first error.
// The OS can accept every write and still fail at flush or close time (disk
// full, quota, a network filesystem), so ignoring these would report success
// for a truncated file.
func flushAndClose(f *os.File) error {
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// copyFile copies path to path + ".bak-<unix timestamp>" with owner-only
// permissions, and returns the new path. The copy is flushed and closed with
// the errors checked, and a copy that fails part way is removed rather than
// left next to the database looking like a usable backup.
func copyFile(path string) (string, error) {
	src, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer src.Close()

	dstPath := path + ".bak-" + strconv.FormatInt(time.Now().Unix(), 10)
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create %s: %w", dstPath, err)
	}
	// The deferred Close only covers the early returns; the success path
	// closes through flushAndClose below, where the error is checked.
	ok := false
	defer func() {
		dst.Close()
		if !ok {
			_ = os.Remove(dstPath)
		}
	}()

	if _, err := io.Copy(dst, src); err != nil {
		return "", fmt.Errorf("copy %s to %s: %w", path, dstPath, err)
	}
	if err := flushAndClose(dst); err != nil {
		return "", fmt.Errorf("finish %s: %w", dstPath, err)
	}
	ok = true
	return dstPath, nil
}
