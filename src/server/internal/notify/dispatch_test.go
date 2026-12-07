package notify

import (
	"testing"

	"github.com/ar-net/ar-net-panel/server/internal/secretbox"
)

func TestOpenChannelConfigEmailSMTPAlias(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"host":"mail.example","port":465,"from":"a@b.c","to":["x@y.z"],"tls":true}`)
	enc, err := box.Seal(plain, []byte("notify:email"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := openChannelConfig(box, "smtp", enc)
	if err != nil {
		t.Fatalf("smtp should open notify:email seal: %v", err)
	}
	if string(got) != string(plain) {
		t.Fatalf("mismatch plain")
	}
	got2, err := openChannelConfig(box, "email", enc)
	if err != nil {
		t.Fatalf("email open: %v", err)
	}
	if string(got2) != string(plain) {
		t.Fatalf("email mismatch")
	}
}
