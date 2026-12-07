// Package anchor writes and checks signed checkpoints of the ledger's hash
// chain.
//
// A checkpoint records the chain head (the hash of the last row), the row
// count and the time, signed with an ed25519 key derived from the approval
// key. Kept somewhere else (a git tag, a gist, a printout), it gives tamper
// evidence even against someone who rewrites the whole SQLite file with a
// freshly computed chain: the rewritten chain no longer has the anchored
// head at the anchored row.
package anchor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pigfox/pigfox-guard/internal/ledger"
)

// Format names the checkpoint format and goes into the signed payload.
const Format = "pigfox-guard-anchor-v1"

// maxFile is the largest checkpoint file Read accepts.
const maxFile = 64 << 10

// Checkpoint is one signed record of the chain head.
type Checkpoint struct {
	Format    string `json:"format"`
	Rows      int    `json:"rows"`
	Head      string `json:"head"`
	Time      string `json:"time"`
	PublicKey string `json:"public_key"`
	Sig       string `json:"sig"`
}

// Keys derives the anchor signing key from the approval key, so a project
// keeps one secret. The derivation is domain-separated: the ed25519 seed is
// SHA-256 of a fixed label and the key, never the approval key itself.
func Keys(approvalKey []byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256(append([]byte(Format+" signing key\n"), approvalKey...))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

func (c Checkpoint) payload() []byte {
	return []byte(strings.Join([]string{c.Format, strconv.Itoa(c.Rows), c.Head, c.Time, c.PublicKey}, "\n"))
}

// Make signs a checkpoint of rows, which must be the whole ledger with an
// intact chain.
func Make(approvalKey []byte, rows []ledger.Entry, now time.Time) (Checkpoint, error) {
	v := ledger.VerifyEntries(rows)
	if !v.OK {
		return Checkpoint{}, fmt.Errorf("refusing to anchor a broken chain: %s", v.Problem)
	}
	if v.Rows == 0 {
		return Checkpoint{}, errors.New("the ledger is empty; there is nothing to anchor")
	}
	pub, priv := Keys(approvalKey)
	c := Checkpoint{Format: Format, Rows: v.Rows, Head: v.Head, Time: now.UTC().Format(ledger.TimeFormat), PublicKey: hex.EncodeToString(pub)}
	c.Sig = hex.EncodeToString(ed25519.Sign(priv, c.payload()))
	return c, nil
}

// Verify checks that c is signed by the key derived from approvalKey and
// that the current ledger rows still hold c's head at c's row count: the
// anchored chain must be a prefix of the current one.
func Verify(approvalKey []byte, c Checkpoint, rows []ledger.Entry) error {
	if c.Format != Format {
		return fmt.Errorf("not a %s checkpoint (format %q)", Format, c.Format)
	}
	pub, _ := Keys(approvalKey)
	if c.PublicKey != hex.EncodeToString(pub) {
		return errors.New("the checkpoint was signed with a different key")
	}
	sig, err := hex.DecodeString(c.Sig)
	if err != nil || !ed25519.Verify(pub, c.payload(), sig) {
		return errors.New("the checkpoint signature is invalid: the checkpoint file was changed")
	}
	v := ledger.VerifyEntries(rows)
	if !v.OK {
		return fmt.Errorf("the ledger chain is broken: %s", v.Problem)
	}
	if c.Rows < 1 || len(rows) < c.Rows {
		return fmt.Errorf("the ledger has %d rows, fewer than the %d anchored: rows were removed or the ledger was replaced", len(rows), c.Rows)
	}
	if got := rows[c.Rows-1].Hash; got != c.Head {
		return fmt.Errorf("row %d has hash %s, not the anchored head %s: the ledger was rewritten", c.Rows, got, c.Head)
	}
	return nil
}

// JSON returns the checkpoint as one line of JSON.
func (c Checkpoint) JSON() string {
	b, _ := json.Marshal(c) // strings and an int: cannot fail
	return string(b)
}

// Write writes c to a new file at path; it never overwrites one.
func Write(path string, c Checkpoint) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, werr := io.WriteString(f, c.JSON()+"\n")
	return errors.Join(werr, f.Close())
}

// Read parses a checkpoint file. Unknown fields are errors.
func Read(path string) (Checkpoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Checkpoint{}, err
	}
	if len(data) > maxFile {
		return Checkpoint{}, fmt.Errorf("%s is larger than %d bytes; not a checkpoint", path, maxFile)
	}
	var c Checkpoint
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Checkpoint{}, fmt.Errorf("%s: not a checkpoint: %w", path, err)
	}
	return c, nil
}
