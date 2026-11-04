// Package audit implements an append-only audit log with a SHA-256 hash chain.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Entry is one audit record.
type Entry struct {
	Seq        int64          `json:"seq"`
	TS         time.Time      `json:"ts"`
	ActorType  string         `json:"actor_type"`
	ActorID    string         `json:"actor_id"`
	IP         string         `json:"ip"`
	Action     string         `json:"action"`
	ObjectType string         `json:"object_type"`
	ObjectID   string         `json:"object_id"`
	Result     string         `json:"result"`
	Details    map[string]any `json:"details"`
	PrevHash   []byte         `json:"prev_hash"`
	Hash       []byte         `json:"hash"`
}

// GenesisHash is prev_hash of the first record.
var GenesisHash = make([]byte, 32)

// Canonical returns deterministic JSON of the hashed fields.
func Canonical(e Entry) ([]byte, error) {
	details, err := canonicalJSON(e.Details)
	if err != nil {
		return nil, err
	}
	// Fixed field order; ts normalized to UTC microseconds (PostgreSQL precision).
	var buf bytes.Buffer
	enc := func(k string, v any, last bool) error {
		kb, _ := json.Marshal(k)
		vb, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
		if !last {
			buf.WriteByte(',')
		}
		return nil
	}
	buf.WriteByte('{')
	fields := []struct {
		k string
		v any
	}{
		{"action", e.Action}, {"actor_id", e.ActorID}, {"actor_type", e.ActorType},
		{"ip", e.IP}, {"object_id", e.ObjectID}, {"object_type", e.ObjectType},
		{"result", e.Result}, {"ts", NormalizeTS(e.TS).Format("2006-01-02T15:04:05.000000Z")},
	}
	if err := enc("details", json.RawMessage(details), false); err != nil {
		return nil, err
	}
	for i, f := range fields {
		if err := enc(f.k, f.v, i == len(fields)-1); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// NormalizeTS truncates to microseconds in UTC.
func NormalizeTS(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

func canonicalJSON(v map[string]any) ([]byte, error) {
	if v == nil {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var x any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&x); err != nil {
		return nil, err
	}
	return json.Marshal(x) // encoding/json sorts map keys
}

// ComputeHash = sha256(prev_hash || canonical_json(entry)).
func ComputeHash(prev []byte, e Entry) ([]byte, error) {
	c, err := Canonical(e)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(c)
	return h.Sum(nil), nil
}

// VerifyChain checks consecutive entries. prev is the expected prev_hash of the first one.
// Returns index of first broken entry or -1.
func VerifyChain(prev []byte, entries []Entry) (int, error) {
	for i, e := range entries {
		if !bytes.Equal(e.PrevHash, prev) {
			return i, fmt.Errorf("seq %d: prev_hash mismatch", e.Seq)
		}
		h, err := ComputeHash(prev, e)
		if err != nil {
			return i, err
		}
		if !bytes.Equal(h, e.Hash) {
			return i, fmt.Errorf("seq %d: hash mismatch (record modified)", e.Seq)
		}
		prev = e.Hash
	}
	return -1, nil
}

// Logger writes entries to PostgreSQL.
type Logger struct{ DB *pgxpool.Pool }

// advisory lock key serializing chain appends
const lockKey = 0x41524e4554 // "ARNET"

// Record appends an entry (sets TS, PrevHash, Hash).
func (l *Logger) Record(ctx context.Context, e Entry) error {
	return pgx.BeginFunc(ctx, l.DB, func(tx pgx.Tx) error { return RecordTx(ctx, tx, e) })
}

// RecordTx appends inside an existing transaction (so audit commits atomically with the change).
func RecordTx(ctx context.Context, tx pgx.Tx, e Entry) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(lockKey)); err != nil {
		return err
	}
	prev := GenesisHash
	var last []byte
	err := tx.QueryRow(ctx, "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").Scan(&last)
	if err == nil {
		prev = last
	} else if err != pgx.ErrNoRows {
		return err
	}
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	e.TS = NormalizeTS(e.TS)
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	if e.Result == "" {
		e.Result = "ok"
	}
	if e.IP != "" {
		a, perr := netip.ParseAddr(e.IP)
		if perr != nil {
			e.IP = ""
		} else {
			e.IP = a.Unmap().String()
		}
	}
	h, err := ComputeHash(prev, e)
	if err != nil {
		return err
	}
	details, _ := canonicalJSON(e.Details)
	var ip any
	if e.IP != "" {
		ip = e.IP
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_log (ts, actor_type, actor_id, ip, action, object_type, object_id, result, details, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11)`,
		e.TS, e.ActorType, e.ActorID, ip, e.Action, e.ObjectType, e.ObjectID, e.Result, string(details), prev, h)
	return err
}

const selectCols = `seq, ts, actor_type::text, actor_id, COALESCE(host(ip),''), action, object_type, object_id, result::text, details::text, prev_hash, hash`

func scan(rows pgx.Rows) ([]Entry, error) {
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var details string
		if err := rows.Scan(&e.Seq, &e.TS, &e.ActorType, &e.ActorID, &e.IP, &e.Action, &e.ObjectType, &e.ObjectID, &e.Result, &details, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		d := json.NewDecoder(bytes.NewReader([]byte(details)))
		d.UseNumber()
		if err := d.Decode(&e.Details); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// List returns newest entries first.
func (l *Logger) List(ctx context.Context, limit int, beforeSeq int64) ([]Entry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if beforeSeq <= 0 {
		beforeSeq = 1<<62 - 1
	}
	rows, err := l.DB.Query(ctx, "SELECT "+selectCols+" FROM audit_log WHERE seq < $1 ORDER BY seq DESC LIMIT $2", beforeSeq, limit)
	if err != nil {
		return nil, err
	}
	return scan(rows)
}

// VerifyResult summarises a full-chain verification.
type VerifyResult struct {
	OK       bool   `json:"ok"`
	Count    int64  `json:"count"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Error    string `json:"error,omitempty"`
	LastHash string `json:"last_hash,omitempty"`
}

// VerifyAll walks the entire chain in batches.
func (l *Logger) VerifyAll(ctx context.Context) (VerifyResult, error) {
	prev := GenesisHash
	var after int64
	var res VerifyResult
	for {
		rows, err := l.DB.Query(ctx, "SELECT "+selectCols+" FROM audit_log WHERE seq > $1 ORDER BY seq ASC LIMIT 1000", after)
		if err != nil {
			return res, err
		}
		batch, err := scan(rows)
		if err != nil {
			return res, err
		}
		if len(batch) == 0 {
			break
		}
		if i, verr := VerifyChain(prev, batch); i >= 0 {
			res.BrokenAt = batch[i].Seq
			res.Error = verr.Error()
			res.Count += int64(i)
			return res, nil
		}
		res.Count += int64(len(batch))
		prev = batch[len(batch)-1].Hash
		after = batch[len(batch)-1].Seq
	}
	res.OK = true
	res.LastHash = fmt.Sprintf("%x", prev)
	return res, nil
}
