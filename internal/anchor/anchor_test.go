package anchor

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pigfox/pigfox-guard/internal/ledger"
)

var key = []byte(strings.Repeat("a", 32))

var when = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// build appends the given commands to a new ledger at path and returns its
// rows.
func build(t *testing.T, path string, cmds ...string) *ledger.Ledger {
	t.Helper()
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	tick := when
	l.SetClock(func() time.Time { tick = tick.Add(time.Second); return tick })
	for _, c := range cmds {
		if _, err := l.Append(ledger.Entry{Kind: ledger.KindDecision, Decision: "allow", Tool: "Bash", Command: c}); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func rowsOf(t *testing.T, l *ledger.Ledger) []ledger.Entry {
	t.Helper()
	rows, err := l.Query("")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestAnchorAppendVerify(t *testing.T) {
	dir := t.TempDir()
	l := build(t, filepath.Join(dir, "ledger.db"), "git status", "git diff", "go test ./...")
	defer l.Close()
	c, err := Make(key, rowsOf(t, l), when)
	if err != nil {
		t.Fatal(err)
	}
	if c.Rows != 3 || c.Format != Format || c.Time != "2026-12-07T12:00:00.000000000Z" || len(c.Sig) != 128 || len(c.PublicKey) != 64 {
		t.Errorf("checkpoint: %+v", c)
	}
	file := filepath.Join(dir, "anchor.json")
	if err := Write(file, c); err != nil {
		t.Fatal(err)
	}
	if err := Write(file, c); err == nil {
		t.Error("Write overwrote an existing checkpoint")
	}
	back, err := Read(file)
	if err != nil || back != c {
		t.Fatalf("Read = %+v, %v", back, err)
	}
	// More rows later: the anchored chain is still a prefix.
	l.Append(ledger.Entry{Kind: ledger.KindDecision, Command: "git log"})
	if err := Verify(key, back, rowsOf(t, l)); err != nil {
		t.Errorf("verify after appends: %v", err)
	}
}

// Someone with write access to the file rewrites the whole ledger with a
// recomputed, internally valid chain: verify passes, the anchor does not.
func TestRewrittenLedgerFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.db")
	l := build(t, path, "git status", "cat .env", "git diff")
	c, _ := Make(key, rowsOf(t, l), when)
	l.Close()
	for _, ext := range []string{"", "-wal", "-shm"} {
		os.Remove(path + ext)
	}
	forged := build(t, path, "git status", "cat README.md", "git diff", "git log")
	defer forged.Close()
	rows := rowsOf(t, forged)
	if v := ledger.VerifyEntries(rows); !v.OK {
		t.Fatalf("the forged chain should verify on its own: %+v", v)
	}
	err := Verify(key, c, rows)
	if err == nil || !strings.Contains(err.Error(), "the ledger was rewritten") {
		t.Errorf("rewritten ledger: %v", err)
	}
	// Cut back to fewer rows than anchored.
	if err := Verify(key, c, rows[:2]); err == nil || !strings.Contains(err.Error(), "fewer than the 3 anchored") {
		t.Errorf("truncated ledger: %v", err)
	}
	// A chain that is broken inside.
	rows[1].Reason = "edited"
	if err := Verify(key, c, rows); err == nil || !strings.Contains(err.Error(), "chain is broken") {
		t.Errorf("broken chain: %v", err)
	}
}

func TestTamperedCheckpointAndWrongKey(t *testing.T) {
	l := build(t, filepath.Join(t.TempDir(), "ledger.db"), "git status", "git diff")
	defer l.Close()
	rows := rowsOf(t, l)
	c, _ := Make(key, rows, when)

	edits := map[string]func(*Checkpoint){
		"rows":   func(c *Checkpoint) { c.Rows = 1 },
		"head":   func(c *Checkpoint) { c.Head = rows[0].Hash },
		"time":   func(c *Checkpoint) { c.Time = "2030-01-01T00:00:00.000000000Z" },
		"sig":    func(c *Checkpoint) { c.Sig = strings.Repeat("0", 128) },
		"no hex": func(c *Checkpoint) { c.Sig = "zz" },
	}
	for name, edit := range edits {
		bad := c
		edit(&bad)
		if err := Verify(key, bad, rows); err == nil || !strings.Contains(err.Error(), "signature is invalid") {
			t.Errorf("tampered %s: %v", name, err)
		}
	}
	other := []byte(strings.Repeat("b", 32))
	if err := Verify(other, c, rows); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Errorf("wrong key: %v", err)
	}
	// A checkpoint forged with another key, claiming that key, still fails.
	forged, _ := Make(other, rows, when)
	if err := Verify(key, forged, rows); err == nil {
		t.Error("checkpoint signed with another key passed")
	}
	bad := c
	bad.Format = "v0"
	if err := Verify(key, bad, rows); err == nil || !strings.Contains(err.Error(), "not a pigfox-guard-anchor-v1") {
		t.Errorf("format: %v", err)
	}
	// A validly signed checkpoint claiming zero rows.
	zero := Checkpoint{Format: Format, Rows: 0, Head: ledger.Genesis, Time: c.Time, PublicKey: c.PublicKey}
	_, priv := Keys(key)
	zero.Sig = hexSig(priv, zero)
	if err := Verify(key, zero, rows); err == nil {
		t.Error("zero-row checkpoint passed")
	}
}

func TestMakeRefuses(t *testing.T) {
	if _, err := Make(key, nil, when); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("empty: %v", err)
	}
	l := build(t, filepath.Join(t.TempDir(), "ledger.db"), "a", "b")
	defer l.Close()
	rows := rowsOf(t, l)
	rows[0].Command = "changed"
	if _, err := Make(key, rows, when); err == nil || !strings.Contains(err.Error(), "broken chain") {
		t.Errorf("broken: %v", err)
	}
}

func TestReadErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Read(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing: want error")
	}
	for name, content := range map[string]string{
		"junk":    "not json",
		"unknown": `{"format":"x","extra":1}`,
		"huge":    strings.Repeat(" ", maxFile+1),
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o644)
		if _, err := Read(p); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if err := Write(filepath.Join(dir, "no", "such", "dir"), Checkpoint{}); err == nil {
		t.Error("Write into a missing directory: want error")
	}
}

func TestKeysAreDerivedNotCopied(t *testing.T) {
	pub, priv := Keys(key)
	if strings.Contains(string(priv.Seed()), string(key)) || len(pub) != 32 {
		t.Error("the seed must not be the approval key")
	}
	pub2, _ := Keys(key)
	if string(pub) != string(pub2) {
		t.Error("derivation is not deterministic")
	}
}

func hexSig(priv ed25519.PrivateKey, c Checkpoint) string {
	return hex.EncodeToString(ed25519.Sign(priv, c.payload()))
}
