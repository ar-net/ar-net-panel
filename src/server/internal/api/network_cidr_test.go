package api

import "testing"

func TestCidrSeedHosts(t *testing.T) {
	hosts := cidrSeedHosts("192.168.2.0/24", 5)
	if len(hosts) != 5 || hosts[0] != "192.168.2.1" || hosts[4] != "192.168.2.5" {
		t.Fatalf("got %#v", hosts)
	}
	if gw := gatewayGuess("192.168.2.0/24"); gw != "192.168.2.1" {
		t.Fatalf("gateway %q", gw)
	}
	if firstCIDR([]string{"", " 10.0.0.0/24 "}) != "10.0.0.0/24" {
		t.Fatal("firstCIDR")
	}
	wide := cidrSeedHosts("10.0.0.0/8", 10)
	if len(wide) != 1 || wide[0] != "10.0.0.1" {
		t.Fatalf("wide %#v", wide)
	}
}
