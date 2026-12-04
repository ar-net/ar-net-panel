package store

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestWirePayloadMatchesJSONEncoder(t *testing.T) {
	// PostgreSQL jsonb::text inserts spaces after : and , — encoder strips them.
	spaced := []byte(`{"size": 90844544, "force": false, "package_signature": "MEUCI+Y/W="}`)
	want, err := wirePayload(spaced)
	if err != nil {
		t.Fatal(err)
	}

	type cmd struct {
		Payload json.RawMessage `json:"payload"`
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"commands": []cmd{{Payload: spaced}}}); err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Commands []struct {
			Payload json.RawMessage `json:"payload"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	got := parsed.Commands[0].Payload
	if !bytes.Equal(want, got) {
		t.Fatalf("wire payload mismatch\nwant: %s\ngot:  %s", want, got)
	}
}
