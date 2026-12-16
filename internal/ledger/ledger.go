// Package ledger is an append-only, hash-chained record of everything a run
// did: every HTTP exchange, every planner decision, every finding and every
// verification. Each entry commits to the previous one, so removing, editing
// or reordering any entry breaks the chain from that point on. With a key
// (PROVENSTRIKE_LEDGER_KEY) the chain is an HMAC chain, so it cannot be
// recomputed by someone who edits the file without the key.
package ledger

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)

// Genesis is the prev value of the first entry.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one line of the ledger.
type Entry struct {
	Seq  int             `json:"seq"`
	Time string          `json:"time"`
	Kind string          `json:"kind"`
	Prev string          `json:"prev"`
	Hash string          `json:"hash"`
	Data json.RawMessage `json:"data"`
}

// Ledger appends entries to a file (or any writer).
type Ledger struct {
	mu   sync.Mutex
	w    io.Writer
	f    *os.File
	key  []byte
	seq  int
	head string
	now  func() time.Time
}

// Create starts a new ledger file. key may be nil for a plain SHA-256 chain.
func Create(file string, key []byte) (*Ledger, error) {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l := New(f, key)
	l.f = f
	return l, nil
}

// New writes a ledger to w.
func New(w io.Writer, key []byte) *Ledger {
	return &Ledger{w: w, key: key, head: Genesis, now: time.Now}
}

// Append records data under kind and returns the entry's hash, which other
// records use as a stable evidence identifier.
func (l *Ledger) Append(kind string, data any) (string, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := Entry{
		Seq:  l.seq + 1,
		Time: l.now().UTC().Format(time.RFC3339Nano),
		Kind: kind,
		Prev: l.head,
		Data: raw,
	}
	e.Hash = digest(l.key, e)
	line, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return "", err
	}
	l.seq = e.Seq
	l.head = e.Hash
	return e.Hash, nil
}

// Head is the hash of the latest entry: a commitment to the whole run.
func (l *Ledger) Head() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head
}

// Len is the number of entries written.
func (l *Ledger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

// Close flushes and closes the underlying file, if any.
func (l *Ledger) Close() error {
	if l.f == nil {
		return nil
	}
	if err := l.f.Sync(); err != nil {
		l.f.Close()
		return err
	}
	return l.f.Close()
}

func digest(key []byte, e Entry) string {
	var h hash.Hash
	if len(key) > 0 {
		h = hmac.New(sha256.New, key)
	} else {
		h = sha256.New()
	}
	io.WriteString(h, "provenstrike-ledger-v1\n")
	io.WriteString(h, strconv.Itoa(e.Seq)+"\n")
	io.WriteString(h, e.Time+"\n")
	io.WriteString(h, e.Kind+"\n")
	io.WriteString(h, e.Prev+"\n")
	h.Write(e.Data)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyResult summarises a chain check.
type VerifyResult struct {
	Entries int
	Head    string
	Kinds   map[string]int
}

// ErrBroken is wrapped when the chain does not verify.
var ErrBroken = errors.New("ledger chain broken")

// Verify re-derives every hash in r and returns the head. It fails at the
// first entry that does not commit to its predecessor.
func Verify(r io.Reader, key []byte) (*VerifyResult, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	res := &VerifyResult{Head: Genesis, Kinds: map[string]int{}}
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return res, fmt.Errorf("%w: entry %d is not valid JSON: %v", ErrBroken, res.Entries+1, err)
		}
		if e.Seq != res.Entries+1 {
			return res, fmt.Errorf("%w: expected seq %d, found %d", ErrBroken, res.Entries+1, e.Seq)
		}
		if e.Prev != res.Head {
			return res, fmt.Errorf("%w: entry %d does not link to entry %d", ErrBroken, e.Seq, e.Seq-1)
		}
		if want := digest(key, e); !hmac.Equal([]byte(want), []byte(e.Hash)) {
			return res, fmt.Errorf("%w: entry %d (%s) was modified or the key is wrong", ErrBroken, e.Seq, e.Kind)
		}
		res.Entries++
		res.Head = e.Hash
		res.Kinds[e.Kind]++
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// Lookup returns the entries whose hash is in ids, reading the whole file.
func Lookup(r io.Reader, ids map[string]bool) (map[string]Entry, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	out := map[string]Entry{}
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return out, err
		}
		if ids[e.Hash] {
			out[e.Hash] = e
		}
	}
	return out, sc.Err()
}
