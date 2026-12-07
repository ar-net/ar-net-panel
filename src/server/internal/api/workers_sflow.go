package api

// workers_sflow.go — sFlow v5 UDP collector (sampled IPv4) → network_netflow_agg.

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

const (
	sflowVersion          = 5
	sflowFormatFlowSample = 1
	sflowFormatFlowExp    = 3
	sflowRecordSampledIPv4 = 3
	sflowRecordSampledHeader = 1
)

// RunSFlowCollector listens for sFlow v5 datagrams and upserts day aggregates.
func (s *Server) RunSFlowCollector(ctx context.Context, addr, defaultTenant string) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		slog.Error("sflow UDP bind", "addr", addr, "err", err)
		return
	}
	defer conn.Close()
	slog.Info("sflow v5 UDP listening", "addr", addr)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	resolver := s.newNetflowSiteResolver(ctx, defaultTenant)
	buf := make([]byte, 65536)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Debug("sflow read", "err", err)
			continue
		}
		unixSec, flows, ok := parseSFlowV5(buf[:n])
		if !ok || len(flows) == 0 {
			continue
		}
		if unixSec == 0 {
			unixSec = uint32(time.Now().Unix())
		}
		s.storeNetflowFlows(ctx, resolver, udpPeerAddr(src), unixSec, flows, "sflow")
	}
}

func parseSFlowV5(pkt []byte) (unixSec uint32, flows []netflowNormalizedFlow, ok bool) {
	if len(pkt) < 28 {
		return 0, nil, false
	}
	if binary.BigEndian.Uint32(pkt[0:4]) != sflowVersion {
		return 0, nil, false
	}
	addrType := binary.BigEndian.Uint32(pkt[4:8])
	off := 8
	switch addrType {
	case 1:
		off += 4
	case 2:
		off += 16
	default:
		return 0, nil, false
	}
	if off+16 > len(pkt) {
		return 0, nil, false
	}
	off += 12 // sub_agent_id, sequence_number, sys_uptime
	nSamples := int(binary.BigEndian.Uint32(pkt[off : off+4]))
	off += 4
	for i := 0; i < nSamples && off+8 <= len(pkt); i++ {
		entFmt := binary.BigEndian.Uint32(pkt[off : off+4])
		sampleLen := int(binary.BigEndian.Uint32(pkt[off+4 : off+8]))
		off += 8
		if sampleLen < 0 || off+sampleLen > len(pkt) {
			break
		}
		body := pkt[off : off+sampleLen]
		off += sampleLen
		switch entFmt & 0xfff {
		case sflowFormatFlowSample:
			flows = append(flows, parseSFlowFlowSample(body, false)...)
		case sflowFormatFlowExp:
			flows = append(flows, parseSFlowFlowSample(body, true)...)
		}
	}
	if len(flows) == 0 {
		return 0, nil, false
	}
	return uint32(time.Now().Unix()), flows, true
}

func parseSFlowFlowSample(body []byte, expanded bool) []netflowNormalizedFlow {
	off := 0
	off += 4 // sequence_number
	if expanded {
		off += 4 // source_id (expanded)
	} else {
		off += 4 // source_id type + index
	}
	if len(body) < off+20 {
		return nil
	}
	samplingRate := binary.BigEndian.Uint32(body[off : off+4])
	off += 20 // sample_pool, drops, input, output
	if off+4 > len(body) {
		return nil
	}
	nRec := int(binary.BigEndian.Uint32(body[off : off+4]))
	off += 4

	var frameLen uint32
	var out []netflowNormalizedFlow
	for i := 0; i < nRec && off+8 <= len(body); i++ {
		dataFmt := binary.BigEndian.Uint32(body[off : off+4])
		recLen := int(binary.BigEndian.Uint32(body[off+4 : off+8]))
		off += 8
		if recLen < 0 || off+recLen > len(body) {
			break
		}
		rec := body[off : off+recLen]
		off += recLen
		switch dataFmt & 0xfff {
		case sflowRecordSampledHeader:
			if len(rec) >= 8 {
				frameLen = binary.BigEndian.Uint32(rec[4:8])
			}
		case sflowRecordSampledIPv4:
			fl, ok := parseSFlowSampledIPv4(rec)
			if !ok {
				continue
			}
			pkts := samplingRate
			if pkts < 1 {
				pkts = 1
			}
			fl.packets = uint64(pkts)
			if frameLen > 0 {
				fl.octets = uint64(frameLen) * uint64(pkts)
			} else {
				fl.octets = uint64(pkts) * 576 // best-effort when header missing
			}
			out = append(out, fl)
		}
	}
	return out
}

func parseSFlowSampledIPv4(rec []byte) (netflowNormalizedFlow, bool) {
	// RFC 3176: protocol, src_ip, dst_ip, src_port, dst_port, tcp_flags, ip_tos (7× uint32)
	if len(rec) < 12 {
		return netflowNormalizedFlow{}, false
	}
	proto := int(binary.BigEndian.Uint32(rec[0:4]))
	srcRaw := binary.BigEndian.Uint32(rec[4:8])
	dstRaw := binary.BigEndian.Uint32(rec[8:12])
	src := netip.AddrFrom4([4]byte{byte(srcRaw >> 24), byte(srcRaw >> 16), byte(srcRaw >> 8), byte(srcRaw)})
	dst := netip.AddrFrom4([4]byte{byte(dstRaw >> 24), byte(dstRaw >> 16), byte(dstRaw >> 8), byte(dstRaw)})
	if !src.Is4() || !dst.Is4() {
		return netflowNormalizedFlow{}, false
	}
	return netflowNormalizedFlow{src: src, dst: dst, proto: proto}, true
}