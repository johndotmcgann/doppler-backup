package main

import "testing"

// TestIsFirstUseMissingDatabase covers the missing-database case behind F24:
// a database file that does not exist yet still counts as first use, so the
// interactive prompt asks for the passphrase twice. The answer must not
// depend on opening (and therefore creating) the file.
func TestIsFirstUseMissingDatabase(t *testing.T) {
	dbPath := setTestDB(t)

	first, err := isFirstUse(dbPath)
	if err != nil {
		t.Fatalf("isFirstUse on a missing database: %v", err)
	}
	if !first {
		t.Fatalf("expected a missing database to count as first use")
	}
}
