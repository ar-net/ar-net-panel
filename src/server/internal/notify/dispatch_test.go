package notify

import (
	"testing"

	"github.com/ar-net/ar-net-panel/server/internal/secretbox"
)

func TestHostUnavailableEmailEventsOptInOnly(t *testing.T) {
	for _, ev := range HostUnavailableEmailEvents {
		if !IsHostUnavailableEmailEvent(ev) {
			t.Fatalf("expected %q to be host-unavailable", ev)
		}
		for _, def := range DefaultSubscribeEvents {
			if def == ev {
				t.Fatalf("%q must not be in DefaultSubscribeEvents (e-mail opt-in)", ev)
			}
		}
	}
	if !IsHostUnavailableEmailEvent("network_check_down") {
		t.Fatal("alias network_check_down should map to check_down")
	}
	if IsHostUnavailableEmailEvent("backup_rpo") {
		t.Fatal("backup_rpo must remain a normal e-mail event")
	}
}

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
