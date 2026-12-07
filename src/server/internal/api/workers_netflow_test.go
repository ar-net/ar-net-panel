package api

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseNetFlowV5(t *testing.T) {
	const unixSec = uint32(1_700_000_000)
	pkt := make([]byte, netflowV5HdrBytes+netflowV5FlowBytes)
	binary.BigEndian.PutUint16(pkt[0:2], netflowV5Version)
	binary.BigEndian.PutUint16(pkt[2:4], 1)
	binary.BigEndian.PutUint32(pkt[8:12], unixSec)
	flow := pkt[netflowV5HdrBytes:]
	copy(flow[0:4], []byte{10, 1, 2, 3})
	copy(flow[4:8], []byte{192, 168, 1, 50})
	binary.BigEndian.PutUint32(flow[16:20], 42)
	binary.BigEndian.PutUint32(flow[20:24], 9000)
	flow[38] = 6 // TCP

	gotSec, flows, ok := parseNetFlowV5(pkt)
	if !ok {
		t.Fatal("expected ok")
	}
	if gotSec != unixSec {
		t.Fatalf("unix secs: got %d want %d", gotSec, unixSec)
	}
	if len(flows) != 1 {
		t.Fatalf("flows len %d", len(flows))
	}
	fl := flows[0]
	wantSrc := netip.MustParseAddr("10.1.2.3")
	wantDst := netip.MustParseAddr("192.168.1.50")
	if fl.src != wantSrc || fl.dst != wantDst {
		t.Fatalf("addrs src=%s dst=%s", fl.src, fl.dst)
	}
	if fl.packets != 42 || fl.octets != 9000 || fl.proto != 6 {
		t.Fatalf("counters pkts=%d oct=%d proto=%d", fl.packets, fl.octets, fl.proto)
	}
}

func TestParseNetFlowV5Rejects(t *testing.T) {
	short := make([]byte, netflowV5HdrBytes-1)
	if _, _, ok := parseNetFlowV5(short); ok {
		t.Fatal("short packet")
	}
	badVer := make([]byte, netflowV5HdrBytes)
	binary.BigEndian.PutUint16(badVer[0:2], 9)
	if _, _, ok := parseNetFlowV5(badVer); ok {
		t.Fatal("bad version")
	}
}