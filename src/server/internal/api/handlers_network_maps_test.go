package api

import "testing"

func TestServiceChipKey(t *testing.T) {
	cases := []struct {
		kind   string
		params string
		want   string
	}{
		{"icmp", "", "ping"},
		{"HTTP", "", "http"},
		{"https", "", "http"},
		{"smb", "", "smb"},
		{"snmp_walk", "", "snmp"},
		{"tcp_port", `{"port":53}`, "dns"},
		{"tcp_port", `{"port":3389}`, "rdp"},
		{"tcp_port", `{"port":22}`, "ssh"},
		{"tcp_port", `{"port":443}`, "http"},
		{"tcp_port", `{"port":445}`, "smb"},
		{"tcp_port", `{"port":9100}`, "print"},
		{"tcp_port", `{"port":1234}`, ""},
		{"udp", "", ""},
	}
	for _, c := range cases {
		if got := serviceChipKey(c.kind, []byte(c.params)); got != c.want {
			t.Fatalf("%s %s: got %q want %q", c.kind, c.params, got, c.want)
		}
	}
}

func TestChipStatus(t *testing.T) {
	if chipStatus(nil) != "na" {
		t.Fatal("nil")
	}
	ok, fail := true, false
	if chipStatus(&ok) != "ok" {
		t.Fatal("ok")
	}
	if chipStatus(&fail) != "fail" {
		t.Fatal("fail")
	}
	sum := emptyServiceSummary()
	for _, k := range []string{"ping", "dns", "http", "snmp", "rdp", "ssh", "smb", "print"} {
		if sum[k] != "na" {
			t.Fatalf("%s = %q", k, sum[k])
		}
	}
}
