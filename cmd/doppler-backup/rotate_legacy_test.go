package main

import (
	"testing"

	"github.com/johndotmcgann/doppler-backup/internal/crypto"
	"github.com/johndotmcgann/doppler-backup/internal/doppler"
	"github.com/johndotmcgann/doppler-backup/internal/store"
)

// TestSnapshotAADForLegacyAndBoundRows pins the AAD lookup that decides how a
// stored row is decrypted: legacy (format 0) rows use nil, AAD-bound rows use
// their project/config. F25 is about making rotation feed legacy rows through
// this same lookup instead of assuming every row is unbound forever.
func TestSnapshotAADForLegacyAndBoundRows(t *testing.T) {
	legacy := store.Snapshot{Project: "proj", Config: "dev", Format: 0}
	if aad := snapshotAADFor(legacy); aad != nil {
		t.Fatalf("expected nil AAD for a legacy snapshot, got %q", aad)
	}

	bound := store.Snapshot{Project: "proj", Config: "dev", Format: snapshotFormatAAD}
	if got, want := string(snapshotAADFor(bound)), string(snapshotAAD("proj", "dev")); got != want {
		t.Fatalf("expected AAD %q for a bound snapshot, got %q", want, got)
	}
}

// TestRunRotateLegacySnapshotRoundTrip covers rotating a database that
// contains a snapshot predating AAD binding (format 0, encrypted with no
// associated data). The old passphrase must stop working and the new one must
// still decrypt the legacy plaintext, whether rotate leaves the row at format
// 0 or upgrades it to the AAD-bound format.
//
// The database is seeded through the backup path so this keeps working if
// opening a nonexistent database stops creating it (F24); store.Open is only
// used on the now-existing file.
func TestRunRotateLegacySnapshotRoundTrip(t *testing.T) {
	path := setTestDB(t)

	seed := &fakeClient{
		projects:         []doppler.Project{{Name: "proj"}},
		configsByProject: map[string][]doppler.Config{"proj": {{Name: "dev"}}},
		secretsByKey:     map[string]map[string]string{"proj/dev": {"KEY": "current"}},
	}
	if err := runBackupWithClient(seed, path, "", "old-passphrase"); err != nil {
		t.Fatalf("seed database via backup: %v", err)
	}

	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	salt, params, err := st.CurrentSalt()
	if err != nil {
		t.Fatalf("current salt: %v", err)
	}
	oldKey, err := crypto.DeriveKey("old-passphrase", salt, crypto.Params(params))
	if err != nil {
		t.Fatalf("derive old key: %v", err)
	}
	plaintext := []byte(`{"KEY":"legacy"}`)
	nonce, ciphertext, err := crypto.Encrypt(oldKey, plaintext, nil)
	if err != nil {
		t.Fatalf("encrypt legacy snapshot: %v", err)
	}
	// A higher id makes this the newest row even if both were written in the
	// same second, so restore picks it.
	if err := st.SaveSnapshot("proj", "dev", 0, nonce, ciphertext); err != nil {
		t.Fatalf("save legacy snapshot: %v", err)
	}
	st.Close()

	if err := runRotate(path, "old-passphrase", "new-passphrase"); err != nil {
		t.Fatalf("run rotate: %v", err)
	}

	client := &fakeClient{}
	if err := runRestoreWithClient(client, path, "proj", "dev", "old-passphrase", 0); err == nil {
		t.Fatalf("expected old passphrase to fail after rotation")
	}
	if err := runRestoreWithClient(client, path, "proj", "dev", "new-passphrase", 0); err != nil {
		t.Fatalf("expected new passphrase to restore the legacy snapshot: %v", err)
	}
	if string(client.uploadedContent) != string(plaintext) {
		t.Fatalf("expected legacy plaintext %q after rotation, got %q", plaintext, client.uploadedContent)
	}
}
