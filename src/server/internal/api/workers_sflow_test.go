package api

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseSFlowV5SampledIPv4(t *testing.T) {
	// Datagram header: v5, IPv4 agent, sub_agent, seq, uptime, 1 sample
	hdr := make([]byte, 0, 128)
	putU32 := func(v uint32) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		hdr = append(hdr, b[:]...)
	}
	putU32(sflowVersion)
	putU32(1) // IPv4 agent
	hdr = append(hdr, 192, 168, 1, 1)
	putU32(0)
	putU32(1)
	putU32(1000)
	putU32(1) // one sample

	// flow_sample body
	flowBody := make([]byte, 0, 256)
	putU32 = func(v uint32) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		flowBody = append(flowBody, b[:]...)
	}
	putU32(1)    // sequence
	putU32(0)    // source_id
	putU32(100)  // sampling_rate
	putU32(0)    // sample_pool
	putU32(0)    // drops
	putU32(1)    // input
	putU32(2)    // output
	putU32(1)    // one flow record

	ipv4Rec := make([]byte, 28)
	binary.BigEndian.PutUint32(ipv4Rec[0:4], 17) // UDP
	binary.BigEndian.PutUint32(ipv4Rec[4:8], 0x0a000001)
	binary.BigEndian.PutUint32(ipv4Rec[8:12], 0x0a000002)

	putU32(sflowRecordSampledIPv4)
	putU32(uint32(len(ipv4Rec)))
	flowBody = append(flowBody, ipv4Rec...)

	sample := make([]byte, 0, 8+len(flowBody))
	putU32 = func(v uint32) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		sample = append(sample, b[:]...)
	}
	putU32(sflowFormatFlowSample)
	putU32(uint32(len(flowBody)))
	sample = append(sample, flowBody...)

	pkt := append(hdr, sample...)

	_, flows, ok := parseSFlowV5(pkt)
	if !ok || len(flows) != 1 {
		t.Fatalf("ok=%v len=%d", ok, len(flows))
	}
	fl := flows[0]
	if fl.src != netip.MustParseAddr("10.0.0.1") || fl.dst != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("addrs %s %s", fl.src, fl.dst)
	}
	if fl.proto != 17 {
		t.Fatalf("proto %d", fl.proto)
	}
	if fl.packets != 100 {
		t.Fatalf("packets %d", fl.packets)
	}
}

func TestParseSFlowV5RejectsVersion(t *testing.T) {
	var pkt [4]byte
	binary.BigEndian.PutUint32(pkt[:], 4)
	if _, _, ok := parseSFlowV5(pkt[:]); ok {
		t.Fatal("bad version")
	}
}