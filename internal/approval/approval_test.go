package approval

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var key = []byte(strings.Repeat("k", 32))

func record() Record {
	return Record{ID: "ap-1", RequestHash: "h", Action: "publish", By: "Jane Doe",
		ApprovedAt: "2026-01-01T00:00:00.000000000Z", ExpiresAt: "2026-01-01T01:00:00.000000000Z"}
}

func TestSignAndCheck(t *testing.T) {
	r := Sign(key, record())
	if len(r.Sig) != 64 || !Valid(key, r) {
		t.Fatalf("signed record not valid: %+v", r)
	}
	if Valid([]byte("other key"), r) {
		t.Error("valid under another key")
	}
	for name, change := range map[string]func(*Record){
		"id":      func(r *Record) { r.ID = "ap-2" },
		"request": func(r *Record) { r.RequestHash = "h2" },
		"action":  func(r *Record) { r.Action = "spend" },
		"by":      func(r *Record) { r.By = "Mallory" },
		"expiry":  func(r *Record) { r.ExpiresAt = "2027-01-01T00:00:00Z" },
	} {
		c := r
		change(&c)
		if Valid(key, c) {
			t.Errorf("changed %s still valid", name)
		}
	}
	inside := time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)
	if !Usable(key, r, inside) {
		t.Error("not usable before expiry")
	}
	if Usable(key, r, inside.Add(time.Hour)) {
		t.Error("usable after expiry")
	}
	bad := record()
	bad.ExpiresAt = "tomorrow"
	if Usable(key, Sign(key, bad), inside) {
		t.Error("usable with an unreadable expiry")
	}
}

func TestJSON(t *testing.T) {
	r := Sign(key, record())
	back, err := FromJSON(r.JSON())
	if err != nil || back != r {
		t.Errorf("round trip: %+v, %v", back, err)
	}
	if _, err := FromJSON("{"); err == nil {
		t.Error("bad JSON: want error")
	}
}

func failRand(t *testing.T) {
	t.Helper()
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	t.Cleanup(func() { randRead = old })
}

func TestNewID(t *testing.T) {
	a, err := NewID()
	b, _ := NewID()
	if err != nil || len(a) != 15 || !strings.HasPrefix(a, "ap-") || a == b {
		t.Errorf("NewID = %q, %q, %v", a, b, err)
	}
	failRand(t)
	if _, err := NewID(); err == nil {
		t.Error("want error when randomness fails")
	}
}

func TestKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := CreateKey(path); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %o", fi.Mode().Perm())
	}
	k, err := LoadKey(path)
	if err != nil || len(k) != 32 {
		t.Errorf("LoadKey = %d bytes, %v", len(k), err)
	}
	if err := CreateKey(path); err == nil {
		t.Error("CreateKey over an existing key: want error")
	}
	if err := CreateKey(filepath.Join(dir, "missing", "key")); err == nil {
		t.Error("CreateKey in a missing directory: want error")
	}
	if _, err := LoadKey(filepath.Join(dir, "nope")); err == nil {
		t.Error("LoadKey of a missing file: want error")
	}

	open := filepath.Join(dir, "open")
	os.WriteFile(open, []byte(strings.Repeat("ab", 32)), 0o644)
	if _, err := LoadKey(open); err == nil || !strings.Contains(err.Error(), "must be 0600") {
		t.Errorf("world-readable key: %v", err)
	}
	for name, content := range map[string]string{"short": "abcd", "not hex": strings.Repeat("zz", 32)} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		os.WriteFile(p, []byte(content), 0o600)
		if _, err := LoadKey(p); err == nil {
			t.Errorf("%s key: want error", name)
		}
	}
	unreadable := filepath.Join(dir, "unreadable")
	os.WriteFile(unreadable, []byte(strings.Repeat("ab", 32)), 0o000)
	if _, err := LoadKey(unreadable); err == nil && os.Geteuid() != 0 {
		t.Error("unreadable key: want error")
	}

	failRand(t)
	if err := CreateKey(filepath.Join(dir, "key2")); err == nil {
		t.Error("want error when randomness fails")
	}
}
