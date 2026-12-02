// Package approval signs and checks human approval records with an HMAC
// key kept in a local file.
package approval

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// randRead is crypto/rand.Read; tests replace it to exercise failures.
var randRead = rand.Read

// Record is one signed approval.
type Record struct {
	ID          string `json:"id"`
	RequestHash string `json:"request_hash"`
	Action      string `json:"action"`
	By          string `json:"by"`
	ApprovedAt  string `json:"approved_at"`
	ExpiresAt   string `json:"expires_at"`
	Sig         string `json:"sig"`
}

func (r Record) payload() []byte {
	return []byte(strings.Join([]string{"pigfox-guard-approval-v1", r.ID, r.RequestHash, r.Action, r.By, r.ApprovedAt, r.ExpiresAt}, "\n"))
}

// Sign fills in r.Sig.
func Sign(key []byte, r Record) Record {
	m := hmac.New(sha256.New, key)
	m.Write(r.payload())
	r.Sig = hex.EncodeToString(m.Sum(nil))
	return r
}

// Valid reports whether r carries a correct signature.
func Valid(key []byte, r Record) bool {
	want := Sign(key, r).Sig
	return hmac.Equal([]byte(want), []byte(r.Sig))
}

// Usable reports whether r is validly signed and not expired at t.
func Usable(key []byte, r Record, t time.Time) bool {
	exp, err := time.Parse(time.RFC3339Nano, r.ExpiresAt)
	return err == nil && Valid(key, r) && t.Before(exp)
}

// JSON returns the record as JSON.
func (r Record) JSON() string {
	b, _ := json.Marshal(r) // only strings: cannot fail
	return string(b)
}

// FromJSON parses a record.
func FromJSON(s string) (Record, error) {
	var r Record
	err := json.Unmarshal([]byte(s), &r)
	return r, err
}

// NewID returns a short random approval id such as "ap-3f9c2a1b7d0e".
func NewID() (string, error) {
	b := make([]byte, 6)
	if _, err := randRead(b); err != nil {
		return "", err
	}
	return "ap-" + hex.EncodeToString(b), nil
}

// CreateKey writes a new random 32-byte key to path with mode 0600. It
// refuses to overwrite an existing file.
func CreateKey(path string) error {
	b := make([]byte, 32)
	if _, err := randRead(b); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("key file %s already exists", path)
	}
	return os.WriteFile(path, []byte(hex.EncodeToString(b)+"\n"), 0o600)
}

// LoadKey reads the key at path. It refuses a key file that other users can
// read or write.
func LoadKey(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %s has mode %o; it must be 0600", path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) < 32 {
		return nil, errors.New("key file " + path + " does not hold a 32-byte hex key")
	}
	return key, nil
}
