package api

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseIPFIXDatagram(t *testing.T) {
	const exportSec = uint32(1_700_000_000)
	const tmplID = uint16(256)

	// Template set: src(8), dst(12), proto(4), octets(1), packets(2)
	tmplBody := make([]byte, 0, 64)
	tmplBody = append(tmplBody, byte(tmplID>>8), byte(tmplID&0xff))
	tmplBody = append(tmplBody, 0, 5)
	fields := []struct {
		ie, ln uint16
	}{
		{ieSrcIPv4, 4}, {ieDstIPv4, 4}, {ieProtocolID, 1}, {ieOctetDeltaCount, 4}, {iePacketDeltaCount, 4},
	}
	for _, f := range fields {
		tmplBody = append(tmplBody, byte(f.ie>>8), byte(f.ie), byte(f.ln>>8), byte(f.ln))
	}
	tmplSetLen := 4 + len(tmplBody)
	tmplSet := make([]byte, tmplSetLen)
	binary.BigEndian.PutUint16(tmplSet[0:2], 2)
	binary.BigEndian.PutUint16(tmplSet[2:4], uint16(tmplSetLen))
	copy(tmplSet[4:], tmplBody)

	// Data set (20-byte record)
	rec := make([]byte, 20)
	copy(rec[0:4], []byte{10, 0, 0, 1})
	copy(rec[4:8], []byte{10, 0, 0, 2})
	rec[8] = 6
	binary.BigEndian.PutUint32(rec[9:13], 8000)
	binary.BigEndian.PutUint32(rec[13:17], 50)
	dataSetLen := 4 + len(rec)
	dataSet := make([]byte, dataSetLen)
	binary.BigEndian.PutUint16(dataSet[0:2], tmplID)
	binary.BigEndian.PutUint16(dataSet[2:4], uint16(dataSetLen))
	copy(dataSet[4:], rec)

	msgLen := 16 + len(tmplSet) + len(dataSet)
	pkt := make([]byte, msgLen)
	binary.BigEndian.PutUint16(pkt[0:2], ipfixVersion)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(msgLen))
	binary.BigEndian.PutUint32(pkt[4:8], exportSec)
	copy(pkt[16:], tmplSet)
	copy(pkt[16+len(tmplSet):], dataSet)

	templates := map[uint16]ipfixTemplate{}
	gotSec, flows, ok := parseIPFIXDatagram(pkt, templates)
	if !ok || len(flows) != 1 {
		t.Fatalf("parse ok=%v flows=%d", ok, len(flows))
	}
	if gotSec != exportSec {
		t.Fatalf("export time %d", gotSec)
	}
	fl := flows[0]
	if fl.src != netip.MustParseAddr("10.0.0.1") || fl.dst != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("ips %s %s", fl.src, fl.dst)
	}
	if fl.proto != 6 || fl.octets != 8000 || fl.packets != 50 {
		t.Fatalf("proto=%d oct=%d pkts=%d", fl.proto, fl.octets, fl.packets)
	}
}

func TestParseIPFIXDatagramRejectsBadVersion(t *testing.T) {
	pkt := make([]byte, 16)
	binary.BigEndian.PutUint16(pkt[0:2], 9)
	if _, _, ok := parseIPFIXDatagram(pkt, map[uint16]ipfixTemplate{}); ok {
		t.Fatal("expected reject")
	}
}