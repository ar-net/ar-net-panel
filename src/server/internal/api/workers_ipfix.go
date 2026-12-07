package api

// workers_ipfix.go — IPFIX (version 10) UDP collector → network_netflow_agg.

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
)

const (
	ipfixVersion = 10
	// IANA information elements parsed by this collector.
	ieOctetDeltaCount  = 1
	iePacketDeltaCount = 2
	ieProtocolID       = 4
	ieSrcIPv4          = 8
	ieDstIPv4          = 12
)

type ipfixTemplateField struct {
	ie     uint16
	length uint16
}

type ipfixTemplate struct {
	fields []ipfixTemplateField
}

// RunIPFIXCollector listens for IPFIX datagrams and upserts day aggregates.
func (s *Server) RunIPFIXCollector(ctx context.Context, addr, defaultTenant string) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		slog.Error("ipfix UDP bind", "addr", addr, "err", err)
		return
	}
	defer conn.Close()
	slog.Info("ipfix UDP listening", "addr", addr)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	var tmplMu sync.Mutex
	templates := map[uint16]ipfixTemplate{}
	resolver := s.newNetflowSiteResolver(ctx, defaultTenant)
	buf := make([]byte, 65536)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Debug("ipfix read", "err", err)
			continue
		}
		tmplMu.Lock()
		exportSec, flows, ok := parseIPFIXDatagram(buf[:n], templates)
		tmplMu.Unlock()
		if !ok || len(flows) == 0 {
			continue
		}
		exporter := udpPeerAddr(src)
		s.storeNetflowFlows(ctx, resolver, exporter, exportSec, flows, "ipfix")
	}
}

func parseIPFIXDatagram(pkt []byte, templates map[uint16]ipfixTemplate) (exportSec uint32, flows []netflowNormalizedFlow, ok bool) {
	if len(pkt) < 16 {
		return 0, nil, false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != ipfixVersion {
		return 0, nil, false
	}
	length := int(binary.BigEndian.Uint16(pkt[2:4]))
	if length > len(pkt) {
		length = len(pkt)
	}
	exportSec = binary.BigEndian.Uint32(pkt[4:8])
	off := 16
	var out []netflowNormalizedFlow
	for off+4 <= length {
		setID := binary.BigEndian.Uint16(pkt[off : off+2])
		setLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if setLen < 4 || off+setLen > length {
			break
		}
		body := pkt[off+4 : off+setLen]
		switch {
		case setID == 2, setID == 3:
			parseIPFIXTemplates(body, setID == 3, templates)
		case setID >= 256:
			if tmpl, found := templates[setID]; found {
				out = append(out, parseIPFIXData(body, tmpl)...)
			}
		}
		off += setLen
	}
	if exportSec == 0 && len(out) == 0 {
		return 0, nil, false
	}
	return exportSec, out, true
}

func parseIPFIXTemplates(body []byte, optsTemplate bool, templates map[uint16]ipfixTemplate) {
	off := 0
	for off+4 <= len(body) {
		tid := binary.BigEndian.Uint16(body[off : off+2])
		count := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if optsTemplate {
			if off+2 > len(body) {
				return
			}
			off += 2 // scope field count
		}
		var fields []ipfixTemplateField
		for i := 0; i < count && off+4 <= len(body); i++ {
			ie := binary.BigEndian.Uint16(body[off : off+2])
			ln := binary.BigEndian.Uint16(body[off+2 : off+4])
			off += 4
			if ie&0x8000 != 0 {
				if off+4 > len(body) {
					return
				}
				off += 4
				ie &= 0x7fff
			}
			fields = append(fields, ipfixTemplateField{ie: ie, length: ln})
		}
		if tid > 0 && len(fields) > 0 {
			templates[tid] = ipfixTemplate{fields: fields}
		}
	}
}

func parseIPFIXData(body []byte, tmpl ipfixTemplate) []netflowNormalizedFlow {
	recSize := 0
	for _, f := range tmpl.fields {
		recSize += int(f.length)
	}
	if recSize <= 0 {
		return nil
	}
	var out []netflowNormalizedFlow
	for off := 0; off+recSize <= len(body); off += recSize {
		var fl netflowNormalizedFlow
		p := off
		var hasSrc, hasDst bool
		for _, f := range tmpl.fields {
			chunk := body[p : p+int(f.length)]
			p += int(f.length)
			switch f.ie {
			case ieSrcIPv4:
				if len(chunk) == 4 {
					fl.src = netip.AddrFrom4([4]byte{chunk[0], chunk[1], chunk[2], chunk[3]})
					hasSrc = true
				}
			case ieDstIPv4:
				if len(chunk) == 4 {
					fl.dst = netip.AddrFrom4([4]byte{chunk[0], chunk[1], chunk[2], chunk[3]})
					hasDst = true
				}
			case ieProtocolID:
				if len(chunk) >= 1 {
					fl.proto = int(chunk[len(chunk)-1])
				}
			case ieOctetDeltaCount:
				fl.octets = readIPFIXUintBE(chunk)
			case iePacketDeltaCount:
				fl.packets = readIPFIXUintBE(chunk)
			}
		}
		if hasSrc && hasDst && fl.src.Is4() && fl.dst.Is4() {
			if fl.packets == 0 {
				fl.packets = 1
			}
			out = append(out, fl)
		}
	}
	return out
}

func readIPFIXUintBE(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = (v << 8) | uint64(c)
	}
	return v
}