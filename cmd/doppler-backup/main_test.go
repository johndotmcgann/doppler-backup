package main

import (
	"bufio"
	"database/sql"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/johndotmcgann/doppler-backup/internal/crypto"
	"github.com/johndotmcgann/doppler-backup/internal/doppler"
	"github.com/johndotmcgann/doppler-backup/internal/store"
)

// testKDFParams uses a much smaller N than crypto.DefaultParams so these
// tests don't pay real scrypt work-factor cost on every DeriveKey call.
var testKDFParams = store.KDFParams{N: 1 << 4, R: 8, P: 1}

// setTestDB returns a fresh temp file path for a test's backup database.
func setTestDB(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "test.db")
}

// fakeClient implements dopplerClient with scripted responses.
type fakeClient struct {
	projects           []doppler.Project
	listProjectsErr    error
	configsByProject   map[string][]doppler.Config
	listConfigsErr     map[string]error
	secretsByKey       map[string]map[string]string
	downloadSecretsErr map[string]error
	uploadedProject    string
	uploadedConfig     string
	uploadedContent    []byte
	uploadedPath       string
	uploadErr          error
	version            string
	versionErr         error
}

func (f *fakeClient) ListProjects() ([]doppler.Project, error) {
	if f.listProjectsErr != nil {
		return nil, f.listProjectsErr
	}
	return f.projects, nil
}

func (f *fakeClient) ListConfigs(project string) ([]doppler.Config, error) {
	if err, ok := f.listConfigsErr[project]; ok {
		return nil, err
	}
	return f.configsByProject[project], nil
}

func (f *fakeClient) DownloadSecrets(project, config string) (map[string]string, error) {
	key := project + "/" + config
	if err, ok := f.downloadSecretsErr[key]; ok {
		return nil, err
	}
	return f.secretsByKey[key], nil
}

func (f *fakeClient) UploadSecrets(project, config, path string) error {
	if f.uploadErr != nil {
		return f.uploadErr
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f.uploadedProject = project
	f.uploadedConfig = config
	f.uploadedContent = content
	f.uploadedPath = path
	return nil
}

func (f *fakeClient) Version() (string, error) {
	if f.versionErr != nil {
		return "", f.versionErr
	}
	if f.version != "" {
		return f.version, nil
	}
	return doppler.MinVersion, nil
}

func TestRunBackupWithClientAllProjects(t *testing.T) {
	dbPath := setTestDB(t)

	client := &fakeClient{
		projects: []doppler.Project{{Name: "proj-a"}, {Name: "proj-b"}},
		configsByProject: map[string][]doppler.Config{
			"proj-a": {{Name: "dev"}},
			"proj-b": {{Name: "prd"}},
		},
		secretsByKey: map[string]map[string]string{
			"proj-a/dev": {"KEY": "val-a"},
			"proj-b/prd": {"KEY": "val-b"},
		},
	}

	if err := runBackupWithClient(client, dbPath, "", "passphrase"); err != nil {
		t.Fatalf("run backup: %v", err)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	snaps, err := st.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(snaps))
	}
}

func TestRunBackupWithClientSingleProjectSkipsListProjects(t *testing.T) {
	dbPath := setTestDB(t)

	client := &fakeClient{
		listProjectsErr: errors.New("ListProjects should not be called when --project is set"),
		configsByProject: map[string][]doppler.Config{
			"proj-a": {{Name: "dev"}},
		},
		secretsByKey: map[string]map[string]string{
			"proj-a/dev": {"KEY": "val"},
		},
	}

	if err := runBackupWithClient(client, dbPath, "proj-a", "passphrase"); err != nil {
		t.Fatalf("run backup: %v", err)
	}
}

func TestRunBackupWithClientPartialFailureTolerated(t *testing.T) {
	dbPath := setTestDB(t)

	client := &fakeClient{
		projects: []doppler.Project{{Name: "proj-a"}},
		configsByProject: map[string][]doppler.Config{
			"proj-a": {{Name: "dev"}, {Name: "prd"}},
		},
		secretsByKey: map[string]map[string]string{
			"proj-a/dev": {"KEY": "val"},
		},
		downloadSecretsErr: map[string]error{
			"proj-a/prd": errors.New("download failed"),
		},
	}

	if err := runBackupWithClient(client, dbPath, "", "passphrase"); err != nil {
		t.Fatalf("expected partial failure to be tolerated, got error: %v", err)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	snaps, err := st.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot from the successful config, got %d", len(snaps))
	}
}

func TestRunBackupWithClientAllFailReturnsError(t *testing.T) {
	dbPath := setTestDB(t)

	client := &fakeClient{
		projects: []doppler.Project{{Name: "proj-a"}},
		listConfigsErr: map[string]error{
			"proj-a": errors.New("list configs failed"),
		},
	}

	if err := runBackupWithClient(client, dbPath, "", "passphrase"); err == nil {
		t.Fatalf("expected error when every backup fails")
	}
}

func TestRunBackupWithClientTooOldVersionFailsFast(t *testing.T) {
	dbPath := setTestDB(t)

	client := &fakeClient{
		version:         "3.0.0",
		listProjectsErr: errors.New("ListProjects should not be called when the version check fails"),
	}

	if err := runBackupWithClient(client, dbPath, "", "passphrase"); err == nil {
		t.Fatalf("expected error for too-old doppler CLI version")
	}
}

func TestRunBackupWithClientVersionCheckErrorFailsFast(t *testing.T) {
	dbPath := setTestDB(t)

	versionErr := errors.New("exec: \"doppler\": executable file not found in $PATH")
	client := &fakeClient{
		versionErr:      versionErr,
		listProjectsErr: errors.New("ListProjects should not be called when the version check fails"),
	}

	err := runBackupWithClient(client, dbPath, "", "passphrase")
	if err == nil {
		t.Fatalf("expected error when the doppler CLI's version can't be determined")
	}
	if !errors.Is(err, versionErr) {
		t.Fatalf("expected the version-check error to propagate, got %v", err)
	}
}

func TestRunRestoreWithClientTooOldVersionFailsFast(t *testing.T) {
	dbPath := setTestDB(t)

	client := &fakeClient{version: "3.0.0"}

	if err := runRestoreWithClient(client, dbPath, "proj", "dev", "passphrase", 0); err == nil {
		t.Fatalf("expected error for too-old doppler CLI version")
	}
	if client.uploadedProject != "" {
		t.Fatalf("expected UploadSecrets to not be called when the version check fails")
	}
}

func TestRunRestoreWithClientVersionCheckErrorFailsFast(t *testing.T) {
	dbPath := setTestDB(t)

	versionErr := errors.New("exec: \"doppler\": executable file not found in $PATH")
	client := &fakeClient{versionErr: versionErr}

	err := runRestoreWithClient(client, dbPath, "proj", "dev", "passphrase", 0)
	if err == nil {
		t.Fatalf("expected error when the doppler CLI's version can't be determined")
	}
	if !errors.Is(err, versionErr) {
		t.Fatalf("expected the version-check error to propagate, got %v", err)
	}
	if client.uploadedProject != "" {
		t.Fatalf("expected UploadSecrets to not be called when the version check fails")
	}
}

func TestRunRestoreWithClientLatestSnapshot(t *testing.T) {
	dbPath := setTestDB(t)

	st, err := store.Create(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	key, err := crypto.DeriveKey("passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	plaintext := []byte(`{"KEY":"val"}`)
	nonce, ciphertext, err := crypto.Encrypt(key, plaintext, snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce, ciphertext); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	client := &fakeClient{}
	if err := runRestoreWithClient(client, dbPath, "proj", "dev", "passphrase", 0); err != nil {
		t.Fatalf("run restore: %v", err)
	}

	if client.uploadedProject != "proj" || client.uploadedConfig != "dev" {
		t.Fatalf("unexpected upload target: project=%q config=%q", client.uploadedProject, client.uploadedConfig)
	}
	if string(client.uploadedContent) != string(plaintext) {
		t.Fatalf("expected uploaded content %q, got %q", plaintext, client.uploadedContent)
	}
	if _, err := os.Stat(client.uploadedPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %q to be removed after restore, stat err: %v", client.uploadedPath, err)
	}
}

// TestRestoreCleansUpTempFileOnSignal verifies the signal handler installed
// around restore's plaintext temp file: it re-execs this test binary as a
// child process that restores a snapshot via a client whose UploadSecrets
// deliberately stalls, sends a termination signal mid-upload, and asserts
// the temp file is gone once the child exits. This exercises the actual
// cleanup path (main.go's signal.Notify/os.Exit), which a plain unit test
// can't reach since it requires killing a real process. SIGHUP is included
// because a dropped SSH session must not leave decrypted secrets behind.
//
// The child reports the temp file's path over a pipe (inherited as fd 3)
// the instant it's created, rather than the parent polling a file on a
// fixed cadence: a blocking read reacts immediately and has no timing
// window to tune, so it isn't prone to the under-CI-load flakiness a
// poll-with-timeout loop is.
func TestRestoreCleansUpTempFileOnSignal(t *testing.T) {
	if os.Getenv("DOPPLER_BACKUP_SIGTEST_CHILD") == "1" {
		signalTestChildMain()
		return
	}

	signals := []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGHUP", syscall.SIGHUP},
	}
	for _, tc := range signals {
		t.Run(tc.name, func(t *testing.T) {
			testRestoreCleansUpTempFileOnSignal(t, tc.sig)
		})
	}
}

func testRestoreCleansUpTempFileOnSignal(t *testing.T, sig syscall.Signal) {
	sigDBPath := filepath.Join(t.TempDir(), "sig.db")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("create notify pipe: %v", err)
	}
	defer r.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestRestoreCleansUpTempFileOnSignal$")
	cmd.Env = append(os.Environ(),
		"DOPPLER_BACKUP_SIGTEST_CHILD=1",
		"DOPPLER_BACKUP_SIGTEST_DB="+sigDBPath,
	)
	cmd.ExtraFiles = []*os.File{w}
	if err := cmd.Start(); err != nil {
		w.Close()
		t.Fatalf("start child: %v", err)
	}
	w.Close() // parent's copy; the child holds its own duped fd 3

	type readResult struct {
		line string
		err  error
	}
	lineCh := make(chan readResult, 1)
	go func() {
		line, err := bufio.NewReader(r).ReadString('\n')
		lineCh <- readResult{line, err}
	}()

	var tempPath string
	select {
	case res := <-lineCh:
		if res.err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatalf("read temp file path from child: %v", res.err)
		}
		tempPath = strings.TrimSuffix(res.line, "\n")
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("child never reported a temp file path")
	}

	if _, err := os.Stat(tempPath); err != nil {
		t.Fatalf("expected temp file to exist before signal: %v", err)
	}

	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatalf("signal child: %v", err)
	}

	waitCh := make(chan struct{})
	go func() {
		_ = cmd.Wait() // the child's exit status is not what's under test
		close(waitCh)
	}()
	select {
	case <-waitCh:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		<-waitCh
		t.Fatalf("child did not exit after SIGINT")
	}

	if _, err := os.Stat(tempPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %q to be removed after %v, stat err: %v", tempPath, sig, err)
	}
}

// signalTestChildMain seeds a snapshot and restores it via a client whose
// UploadSecrets reports the temp file path over fd 3 and stalls, giving the
// parent test a window to deliver SIGINT.
func signalTestChildMain() {
	dbPath := os.Getenv("DOPPLER_BACKUP_SIGTEST_DB")

	st, err := store.Create(dbPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		log.Fatalf("ensure salt: %v", err)
	}
	key, err := crypto.DeriveKey("passphrase", salt, crypto.Params(params))
	if err != nil {
		log.Fatalf("derive key: %v", err)
	}
	nonce, ciphertext, err := crypto.Encrypt(key, []byte(`{"KEY":"val"}`), snapshotAAD("proj", "dev"))
	if err != nil {
		log.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce, ciphertext); err != nil {
		log.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	client := &slowUploadClient{notify: os.NewFile(3, "notify-pipe"), stall: make(chan struct{})}
	if err := runRestoreWithClient(client, dbPath, "proj", "dev", "passphrase", 0); err != nil {
		log.Fatalf("restore: %v", err)
	}
}

// slowUploadClient reports the temp file path it was handed over notify and
// then blocks until the process is signalled, simulating an upload that's
// still in flight when a signal arrives. Blocking on a channel (rather than
// sleeping for a fixed duration) means a signal handler failure can never be
// masked by the upload completing on its own.
type slowUploadClient struct {
	notify *os.File
	stall  <-chan struct{}
}

func (c *slowUploadClient) ListProjects() ([]doppler.Project, error) { return nil, nil }
func (c *slowUploadClient) ListConfigs(string) ([]doppler.Config, error) {
	return nil, nil
}
func (c *slowUploadClient) DownloadSecrets(string, string) (map[string]string, error) {
	return nil, nil
}
func (c *slowUploadClient) UploadSecrets(_, _, path string) error {
	if _, err := c.notify.WriteString(path + "\n"); err != nil {
		return err
	}
	<-c.stall
	return nil
}
func (c *slowUploadClient) Version() (string, error) { return doppler.MinVersion, nil }

func TestPlaintextTempDirPrefersTmpfs(t *testing.T) {
	dir := plaintextTempDir()
	if _, err := os.Stat("/dev/shm"); err == nil {
		if dir != "/dev/shm" {
			t.Fatalf("expected /dev/shm when available, got %q", dir)
		}
	}
}

// TestCreatePlaintextTempFallsBackToDefaultDir covers the case where the
// memory-backed directory exists but is unusable (read-only, full, or
// restricted in a container/CI sandbox): the temp file must still be
// created in the OS default temp dir rather than failing the restore.
func TestCreatePlaintextTempFallsBackToDefaultDir(t *testing.T) {
	defaultDir := t.TempDir()
	t.Setenv("TMPDIR", defaultDir)

	unusable := filepath.Join(t.TempDir(), "does-not-exist")

	f, err := createPlaintextTemp(unusable)
	if err != nil {
		t.Fatalf("expected fallback to %q to succeed, got: %v", defaultDir, err)
	}
	defer os.Remove(f.Name())
	f.Close()

	if dir := filepath.Dir(f.Name()); dir != defaultDir {
		t.Fatalf("expected temp file in fallback dir %q, got %q", defaultDir, dir)
	}
}

// TestCreatePlaintextTempWarnsOnFallback asserts the fallback branch prints a
// warning to stderr so the user knows decrypted secrets landed on real disk.
func TestCreatePlaintextTempWarnsOnFallback(t *testing.T) {
	defaultDir := t.TempDir()
	t.Setenv("TMPDIR", defaultDir)

	unusable := filepath.Join(t.TempDir(), "does-not-exist")

	var out string
	var f *os.File
	var err error
	out = captureStderr(t, func() {
		f, err = createPlaintextTemp(unusable)
	})
	if err != nil {
		t.Fatalf("expected fallback to succeed, got: %v", err)
	}
	defer os.Remove(f.Name())
	f.Close()

	if out == "" {
		t.Fatalf("expected a warning on stderr when falling back to the OS temp dir")
	}
	if !strings.Contains(out, "writing decrypted secrets to") {
		t.Fatalf("expected warning to mention writing decrypted secrets, got %q", out)
	}
}

// TestCreatePlaintextTempErrorsWhenFallbackAlsoFails asserts the fallback is
// a single retry, not a loop: if the OS default temp dir is unusable too, the
// error surfaces to the caller.
func TestCreatePlaintextTempErrorsWhenFallbackAlsoFails(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "also-does-not-exist"))

	unusable := filepath.Join(t.TempDir(), "does-not-exist")
	if f, err := createPlaintextTemp(unusable); err == nil {
		os.Remove(f.Name())
		t.Fatalf("expected an error when neither temp dir is usable")
	}
}

// TestCreatePlaintextTempUsesDirWhenUsable asserts the preferred dir is used
// without a needless retry when it works.
func TestCreatePlaintextTempUsesDirWhenUsable(t *testing.T) {
	dir := t.TempDir()

	f, err := createPlaintextTemp(dir)
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer os.Remove(f.Name())
	f.Close()

	if got := filepath.Dir(f.Name()); got != dir {
		t.Fatalf("expected temp file in %q, got %q", dir, got)
	}
}

func TestRunRestoreWithClientSpecificSnapshotID(t *testing.T) {
	dbPath := setTestDB(t)

	st, err := store.Create(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	key, err := crypto.DeriveKey("passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}

	firstPlaintext := []byte(`{"KEY":"first"}`)
	nonce1, ciphertext1, err := crypto.Encrypt(key, firstPlaintext, snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce1, ciphertext1); err != nil {
		t.Fatalf("save snapshot 1: %v", err)
	}
	firstSnap, err := st.LatestSnapshot("proj", "dev")
	if err != nil {
		t.Fatalf("latest snapshot: %v", err)
	}

	secondPlaintext := []byte(`{"KEY":"second"}`)
	nonce2, ciphertext2, err := crypto.Encrypt(key, secondPlaintext, snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce2, ciphertext2); err != nil {
		t.Fatalf("save snapshot 2: %v", err)
	}
	st.Close()

	client := &fakeClient{}
	if err := runRestoreWithClient(client, dbPath, "proj", "dev", "passphrase", firstSnap.ID); err != nil {
		t.Fatalf("run restore: %v", err)
	}
	if string(client.uploadedContent) != string(firstPlaintext) {
		t.Fatalf("expected restore of first snapshot %q, got %q", firstPlaintext, client.uploadedContent)
	}
}

func TestRunRestoreWithClientNoSnapshotFound(t *testing.T) {
	dbPath := setTestDB(t)

	st, err := store.Create(dbPath)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	st.Close()

	client := &fakeClient{}
	if err := runRestoreWithClient(client, dbPath, "proj", "dev", "passphrase", 0); err == nil {
		t.Fatalf("expected error when no snapshot exists")
	}
}

func TestReadCommandsDoNotCreateMissingDatabase(t *testing.T) {
	client := &fakeClient{}
	cases := []struct {
		name string
		run  func(string) error
	}{
		{"list", func(path string) error { return runList(path, "") }},
		{"restore", func(path string) error {
			return runRestoreWithClient(client, path, "proj", "dev", "passphrase", 0)
		}},
		{"rotate", func(path string) error { return runRotate(path, "old-passphrase", "new-passphrase") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := setTestDB(t)
			if err := tc.run(path); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("expected ErrNotFound, got %v", err)
			}
			if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
				t.Fatalf("read command must not create the database, stat err: %v", statErr)
			}
		})
	}
}

func TestIsFirstUseMissingDatabaseIsTrueWithoutCreating(t *testing.T) {
	dbPath := setTestDB(t)

	first, err := isFirstUse(dbPath)
	if err != nil {
		t.Fatalf("isFirstUse: %v", err)
	}
	if !first {
		t.Fatalf("expected a missing database to be first use")
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("isFirstUse must not create the database, stat err: %v", statErr)
	}
}

func TestRunRestoreWithClientWrongPassphraseFails(t *testing.T) {
	dbPath := setTestDB(t)

	st, err := store.Create(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	key, err := crypto.DeriveKey("correct-passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	nonce, ciphertext, err := crypto.Encrypt(key, []byte(`{"KEY":"val"}`), snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce, ciphertext); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	client := &fakeClient{}
	err = runRestoreWithClient(client, dbPath, "proj", "dev", "wrong-passphrase", 0)
	if err == nil {
		t.Fatalf("expected error when restoring with the wrong passphrase")
	}
	if !strings.Contains(err.Error(), "incorrect passphrase or corrupted snapshot") {
		t.Fatalf("expected decrypt error, got %v", err)
	}
}

func TestRunBackupWithClientWrongPassphraseFails(t *testing.T) {
	dbPath := setTestDB(t)

	st, err := store.Create(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	key, err := crypto.DeriveKey("correct-passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	nonce, ciphertext, err := crypto.Encrypt(key, []byte(`{"KEY":"val"}`), snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce, ciphertext); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	client := &fakeClient{
		projects: []doppler.Project{{Name: "proj"}},
		configsByProject: map[string][]doppler.Config{
			"proj": {{Name: "dev"}},
		},
		secretsByKey: map[string]map[string]string{
			"proj/dev": {"KEY": "val"},
		},
	}

	err = runBackupWithClient(client, dbPath, "", "wrong-passphrase")
	if err == nil {
		t.Fatalf("expected error when backing up with the wrong passphrase")
	}
	if !strings.Contains(err.Error(), "passphrase does not match database") {
		t.Fatalf("expected wrapped passphrase mismatch error, got %v", err)
	}
	if !strings.Contains(err.Error(), dbPath) {
		t.Fatalf("expected error to include db path %q, got %v", dbPath, err)
	}
	if !strings.Contains(err.Error(), ".bak-*") {
		t.Fatalf("expected error to mention .bak-* recovery, got %v", err)
	}
	if !strings.Contains(err.Error(), "incorrect passphrase or corrupted snapshot") {
		t.Fatalf("expected wrapped decrypt cause, got %v", err)
	}

	st, err = store.Create(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st.Close()
	snaps, err := st.ListSnapshots("")
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected the wrong-passphrase backup to write no snapshot (count unchanged at 1), got %d", len(snaps))
	}
}

// TestRunRestoreWithClientRejectsCrossConfigSwap exercises the exact attack
// F15 describes: with write access to the database, an attacker swaps the
// ciphertext between two configs' rows. AAD binding must make restore fail
// instead of silently uploading the other config's secrets.
func TestRunRestoreWithClientRejectsCrossConfigSwap(t *testing.T) {
	dbPath := setTestDB(t)

	st, err := store.Create(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	key, err := crypto.DeriveKey("passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}

	devNonce, devCipher, err := crypto.Encrypt(key, []byte(`{"KEY":"dev"}`), snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt dev: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, devNonce, devCipher); err != nil {
		t.Fatalf("save dev snapshot: %v", err)
	}
	prdNonce, prdCipher, err := crypto.Encrypt(key, []byte(`{"KEY":"prd"}`), snapshotAAD("proj", "prd"))
	if err != nil {
		t.Fatalf("encrypt prd: %v", err)
	}
	if err := st.SaveSnapshot("proj", "prd", snapshotFormatAAD, prdNonce, prdCipher); err != nil {
		t.Fatalf("save prd snapshot: %v", err)
	}

	dev, err := st.LatestSnapshot("proj", "dev")
	if err != nil {
		t.Fatalf("latest dev snapshot: %v", err)
	}
	prd, err := st.LatestSnapshot("proj", "prd")
	if err != nil {
		t.Fatalf("latest prd snapshot: %v", err)
	}
	st.Close()

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	if _, err := raw.Exec(`UPDATE snapshots SET nonce = ?, ciphertext = ? WHERE id = ?`, prd.Nonce, prd.Ciphertext, dev.ID); err != nil {
		t.Fatalf("swap dev row: %v", err)
	}
	if _, err := raw.Exec(`UPDATE snapshots SET nonce = ?, ciphertext = ? WHERE id = ?`, dev.Nonce, dev.Ciphertext, prd.ID); err != nil {
		t.Fatalf("swap prd row: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	client := &fakeClient{}
	if err := runRestoreWithClient(client, dbPath, "proj", "dev", "passphrase", 0); err == nil {
		t.Fatalf("expected restore to fail after swapping ciphertext across configs")
	}
}

func TestRunRotateEndToEnd(t *testing.T) {
	path := setTestDB(t)

	st, err := store.Create(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	oldKey, err := crypto.DeriveKey("old-passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive old key: %v", err)
	}
	nonce, ciphertext, err := crypto.Encrypt(oldKey, []byte(`{"KEY":"val"}`), snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce, ciphertext); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	if err := runRotate(path, "old-passphrase", "new-passphrase"); err != nil {
		t.Fatalf("run rotate: %v", err)
	}

	matches, err := filepath.Glob(path + ".bak-*")
	if err != nil {
		t.Fatalf("glob backup files: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 backup file, got %v", matches)
	}

	client := &fakeClient{}
	if err := runRestoreWithClient(client, path, "proj", "dev", "old-passphrase", 0); err == nil {
		t.Fatalf("expected old passphrase to fail after rotation")
	}
	if err := runRestoreWithClient(client, path, "proj", "dev", "new-passphrase", 0); err != nil {
		t.Fatalf("expected new passphrase to succeed after rotation: %v", err)
	}
}

// TestRunRotateUpgradesLegacyFormat verifies F25: rotate re-encrypts a
// pre-AAD (format 0) snapshot with project/config associated data and updates
// its format flag, so the F15 binding protection reaches legacy rows too.
func TestRunRotateUpgradesLegacyFormat(t *testing.T) {
	path := setTestDB(t)

	st, err := store.Create(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	oldKey, err := crypto.DeriveKey("old-passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive old key: %v", err)
	}
	nonce, ciphertext, err := crypto.Encrypt(oldKey, []byte(`{"KEY":"val"}`), nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", 0, nonce, ciphertext); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	if err := runRotate(path, "old-passphrase", "new-passphrase"); err != nil {
		t.Fatalf("run rotate: %v", err)
	}

	st, err = store.Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	snap, err := st.LatestSnapshot("proj", "dev")
	if err != nil {
		t.Fatalf("latest snapshot: %v", err)
	}
	if snap == nil {
		t.Fatalf("snapshot missing after rotation")
	}
	if snap.Format != snapshotFormatAAD {
		t.Fatalf("expected legacy snapshot upgraded to format %d, got %d", snapshotFormatAAD, snap.Format)
	}
	st.Close()

	client := &fakeClient{}
	if err := runRestoreWithClient(client, path, "proj", "dev", "new-passphrase", 0); err != nil {
		t.Fatalf("expected new passphrase to restore upgraded snapshot: %v", err)
	}
}

// TestRunRotateWrongPassphraseLeavesNoBackup verifies F16: a wrong
// --old-passphrase must fail before the database is copied, so no stale
// ".bak-<ts>" full copy is left next to it.
func TestRunRotateWrongPassphraseLeavesNoBackup(t *testing.T) {
	path := setTestDB(t)

	st, err := store.Create(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.EnsureSalt(crypto.GenerateSalt, testKDFParams)
	if err != nil {
		t.Fatalf("ensure salt: %v", err)
	}
	key, err := crypto.DeriveKey("correct-passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	nonce, ciphertext, err := crypto.Encrypt(key, []byte(`{"KEY":"val"}`), snapshotAAD("proj", "dev"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := st.SaveSnapshot("proj", "dev", snapshotFormatAAD, nonce, ciphertext); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	err = runRotate(path, "wrong-passphrase", "new-passphrase")
	if err == nil {
		t.Fatalf("expected runRotate to fail with the wrong old passphrase")
	}
	if !strings.Contains(err.Error(), "passphrase does not match database") {
		t.Fatalf("expected wrapped passphrase mismatch error, got %v", err)
	}

	leftovers, err := filepath.Glob(path + ".bak-*")
	if err != nil {
		t.Fatalf("glob backup files: %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected no backup file after a wrong-passphrase failure, found %v", leftovers)
	}
}

func TestCopyFileCreatesRestrictedBackup(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.db")
	if err := os.WriteFile(src, []byte("db-contents"), 0o600); err != nil {
		t.Fatalf("write source file: %v", err)
	}

	dst, err := copyFile(src)
	if err != nil {
		t.Fatalf("copy file: %v", err)
	}

	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("stat backup file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected backup file permissions 0o600, got %o", perm)
	}
	content, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read backup file: %v", err)
	}
	if string(content) != "db-contents" {
		t.Fatalf("expected backup content %q, got %q", "db-contents", content)
	}
}

func TestCopyFileFailsOnExistingDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.db")
	if err := os.WriteFile(src, []byte("db-contents"), 0o600); err != nil {
		t.Fatalf("write source file: %v", err)
	}

	first, err := copyFile(src)
	if err != nil {
		t.Fatalf("copy file: %v", err)
	}
	// Pre-create the exact destination copyFile will pick next, rather than
	// relying on same-second timing, to reliably exercise the O_EXCL path.
	if err := os.WriteFile(first, []byte("already-here"), 0o600); err != nil {
		t.Fatalf("recreate backup file: %v", err)
	}

	if _, err := copyFile(src); err == nil {
		t.Fatalf("expected error when backup destination already exists")
	}
}

// A copy that fails after the destination was created must not leave a
// partial ".bak-" file behind: next to the database it would look like a
// usable backup. A directory as the source makes io.Copy fail (EISDIR)
// after os.Open and the O_EXCL create have both succeeded.
func TestCopyFileRemovesPartialBackupOnFailure(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.db")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatalf("create directory as source: %v", err)
	}

	if _, err := copyFile(src); err == nil {
		t.Fatalf("expected an error copying a directory")
	}

	leftovers, err := filepath.Glob(src + ".bak-*")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected the failed copy to be removed, found %v", leftovers)
	}
}

// flushAndClose is what turns a flush/close failure into a copyFile error.
// Syncing a file that is already closed fails, which stands in for the real
// causes (disk full, quota) that can't be provoked portably in a test.
func TestFlushAndCloseReportsErrors(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "ok"))
	if err != nil {
		t.Fatalf("create file: %v", err)
	}
	if _, err := f.WriteString("data"); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := flushAndClose(f); err != nil {
		t.Fatalf("expected an open file to flush and close cleanly: %v", err)
	}
	if _, err := f.WriteString("more"); err == nil {
		t.Fatalf("expected the file to be closed after flushAndClose")
	}

	if err := flushAndClose(f); err == nil {
		t.Fatalf("expected an error flushing a file that is already closed")
	}
}

// captureStderr runs fn with os.Stderr redirected and returns what it wrote.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("create pipe: %v", err)
	}
	defer r.Close()
	orig := os.Stderr
	os.Stderr = w
	fn()
	os.Stderr = orig
	if err := w.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read captured stderr: %v", err)
	}
	return string(out)
}

func TestRemovePlaintext(t *testing.T) {
	dir := t.TempDir()

	present := filepath.Join(dir, "plain.tmp")
	if err := os.WriteFile(present, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	if out := captureStderr(t, func() { removePlaintext(present) }); out != "" {
		t.Fatalf("expected no output removing an existing file, got %q", out)
	}
	if _, err := os.Stat(present); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected the file to be removed, stat err = %v", err)
	}

	// Already gone is fine: the signal handler and the deferred call can both run.
	if out := captureStderr(t, func() { removePlaintext(present) }); out != "" {
		t.Fatalf("expected no output for an already-removed file, got %q", out)
	}

	// A removal that fails must be reported, not swallowed. A non-empty
	// directory fails with ENOTEMPTY even for root, so this holds in the
	// container too.
	stuck := filepath.Join(dir, "stuck")
	if err := os.Mkdir(stuck, 0o700); err != nil {
		t.Fatalf("create directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stuck, "child"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write child: %v", err)
	}
	out := captureStderr(t, func() { removePlaintext(stuck) })
	if !strings.Contains(out, "could not remove decrypted temp file "+stuck) || !strings.Contains(out, "delete it manually") {
		t.Fatalf("expected a warning naming the file, got %q", out)
	}
}

func TestRequiredFlagsEnforced(t *testing.T) {
	// --passphrase is intentionally not required on any command: omitting
	// it falls back to an interactive prompt, or errors when stdin isn't a
	// terminal (see TestResolvePassphrase / TestResolveEncryptPassphrase /
	// TestResolveNewPassphrase).
	var dbPath string
	restoreCmd := newRestoreCmd(&dbPath)
	restoreCmd.SetArgs([]string{"--project", "p"})
	restoreCmd.SilenceUsage = true
	restoreCmd.SilenceErrors = true
	if err := restoreCmd.Execute(); err == nil {
		t.Fatalf("expected error when --config is missing from restore")
	}
}

// TestNonInteractivePassphraseRequired exercises each subcommand's RunE
// end-to-end with no passphrase flag set. go test's stdin isn't a
// terminal, so each should error rather than fall back to a default or
// block on a prompt. This also covers rotate, closing the gap noted (but
// marked moot, since F04 removed rotate's required-flag enforcement
// entirely) as F06 in TECH_DEBT_AUDIT.md.
func TestNonInteractivePassphraseRequired(t *testing.T) {
	dbPath := setTestDB(t)

	backupCmd := newBackupCmd(&dbPath)
	backupCmd.SetArgs([]string{})
	backupCmd.SilenceUsage = true
	backupCmd.SilenceErrors = true
	if err := backupCmd.Execute(); err == nil {
		t.Fatalf("expected error when backup has no passphrase and stdin isn't a terminal")
	}

	restoreCmd := newRestoreCmd(&dbPath)
	restoreCmd.SetArgs([]string{"--project", "p", "--config", "c"})
	restoreCmd.SilenceUsage = true
	restoreCmd.SilenceErrors = true
	if err := restoreCmd.Execute(); err == nil {
		t.Fatalf("expected error when restore has no passphrase and stdin isn't a terminal")
	}

	rotateCmd := newRotateCmd(&dbPath)
	rotateCmd.SetArgs([]string{})
	rotateCmd.SilenceUsage = true
	rotateCmd.SilenceErrors = true
	if err := rotateCmd.Execute(); err == nil {
		t.Fatalf("expected error when rotate has no passphrase and stdin isn't a terminal")
	}
}

func TestResolvePassphrase(t *testing.T) {
	pass, err := resolvePassphrase("explicit", "Passphrase", "--passphrase")
	if err != nil || pass != "explicit" {
		t.Fatalf("expected explicit flag value to win, got %q, %v", pass, err)
	}

	// go test's stdin isn't a terminal, so an empty flag errors rather than
	// falling back to a default or blocking on a prompt.
	if _, err := resolvePassphrase("", "Passphrase", "--passphrase"); err == nil {
		t.Fatalf("expected error for non-interactive stdin with no flag")
	}

	// resolvePassphrase is decrypt-only and deliberately does not enforce
	// minPassphraseLength, since the database may predate that floor.
	pass, err = resolvePassphrase("short", "Passphrase", "--passphrase")
	if err != nil || pass != "short" {
		t.Fatalf("expected short flag value to pass through unchanged, got %q, %v", pass, err)
	}
}

func TestResolveEncryptPassphrase(t *testing.T) {
	pass, err := resolveEncryptPassphrase("explicit-long-enough", "Passphrase", "--passphrase", "Confirm passphrase")
	if err != nil || pass != "explicit-long-enough" {
		t.Fatalf("expected explicit flag value to win, got %q, %v", pass, err)
	}

	if _, err := resolveEncryptPassphrase("short", "Passphrase", "--passphrase", ""); err == nil {
		t.Fatalf("expected error for a too-short passphrase")
	}

	if _, err := resolveEncryptPassphrase("", "Passphrase", "--passphrase", "Confirm passphrase"); err == nil {
		t.Fatalf("expected error for non-interactive stdin with no flag")
	}
}

func TestResolveNewPassphrase(t *testing.T) {
	pass, err := resolveNewPassphrase("explicit-long-enough")
	if err != nil || pass != "explicit-long-enough" {
		t.Fatalf("expected explicit flag value to win, got %q, %v", pass, err)
	}

	if _, err := resolveNewPassphrase("short"); err == nil {
		t.Fatalf("expected error for a too-short passphrase")
	}

	if _, err := resolveNewPassphrase(""); err == nil {
		t.Fatalf("expected error for non-interactive stdin with no flag")
	}
}

func TestValidatePassphraseStrength(t *testing.T) {
	if err := validatePassphraseStrength("123456789012"); err != nil {
		t.Fatalf("expected exactly minPassphraseLength runes to pass, got %v", err)
	}
	if err := validatePassphraseStrength("12345678901"); err == nil {
		t.Fatalf("expected one rune short of minPassphraseLength to fail")
	}
	if err := validatePassphraseStrength(""); err == nil {
		t.Fatalf("expected empty passphrase to fail")
	}
	// Multi-byte runes (é is 2 bytes in UTF-8) must be counted by rune, not
	// byte length: 12 é's is 24 bytes but exactly 12 runes.
	multiByte := strings.Repeat("é", minPassphraseLength)
	if err := validatePassphraseStrength(multiByte); err != nil {
		t.Fatalf("expected %d multi-byte runes to satisfy the minimum, got %v", minPassphraseLength, err)
	}
}

func TestRunListEmptyAndPopulated(t *testing.T) {
	dbPath := setTestDB(t)

	empty, err := store.Create(dbPath)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	empty.Close()

	if err := runList(dbPath, ""); err != nil {
		t.Fatalf("run list (empty): %v", err)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.SaveSnapshot("proj-a", "dev", 0, []byte("n"), []byte("c")); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	st.Close()

	if err := runList(dbPath, ""); err != nil {
		t.Fatalf("run list (populated): %v", err)
	}
	if err := runList(dbPath, "proj-a"); err != nil {
		t.Fatalf("run list (filtered): %v", err)
	}
	if err := runList(dbPath, "no-such-project"); err != nil {
		t.Fatalf("run list (filtered, no matches): %v", err)
	}
}
