package api

// workers_netflow.go — background NetFlow v5 UDP collector → network_netflow_agg.

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
)

const (
	netflowV5Version   = 5
	netflowV5HdrBytes  = 24
	netflowV5FlowBytes = 48
	netflowV5MaxFlows  = 30
)

type netflowV5Flow struct {
	src, dst    netip.Addr
	proto       int
	packets     uint32
	octets      uint32
	first, last uint32
}

type netflowAggKey struct {
	tenantID, siteID string
	day              string
	src, dst         string
	proto            int
}

// RunNetFlowCollector listens on UDP addr for NetFlow v5 datagrams and upserts day aggregates.
func (s *Server) RunNetFlowCollector(ctx context.Context, addr, defaultTenant string) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		slog.Error("netflow UDP bind", "addr", addr, "err", err)
		return
	}
	defer conn.Close()
	slog.Info("netflow v5 UDP listening", "addr", addr)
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
			slog.Debug("netflow read", "err", err)
			continue
		}
		pkt := buf[:n]
		unixSec, flows, ok := parseNetFlowV5(pkt)
		if !ok {
			continue
		}
		exporter := udpPeerAddr(src)
		norm := make([]netflowNormalizedFlow, 0, len(flows))
		for _, fl := range flows {
			norm = append(norm, netflowNormalizedFlow{
				src: fl.src, dst: fl.dst, proto: fl.proto,
				packets: uint64(fl.packets), octets: uint64(fl.octets),
			})
		}
		s.storeNetflowFlows(ctx, resolver, exporter, unixSec, norm, "netflow")
	}
}

func parseNetFlowV5(pkt []byte) (unixSecs uint32, flows []netflowV5Flow, ok bool) {
	if len(pkt) < netflowV5HdrBytes {
		return 0, nil, false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != netflowV5Version {
		return 0, nil, false
	}
	count := int(binary.BigEndian.Uint16(pkt[2:4]))
	if count < 1 {
		return 0, nil, false
	}
	if count > netflowV5MaxFlows {
		count = netflowV5MaxFlows
	}
	unixSecs = binary.BigEndian.Uint32(pkt[8:12])
	need := netflowV5HdrBytes + count*netflowV5FlowBytes
	if len(pkt) < need {
		return 0, nil, false
	}
	off := netflowV5HdrBytes
	for i := 0; i < count; i++ {
		rec := pkt[off : off+netflowV5FlowBytes]
		off += netflowV5FlowBytes
		src := netip.AddrFrom4([4]byte{rec[0], rec[1], rec[2], rec[3]})
		dst := netip.AddrFrom4([4]byte{rec[4], rec[5], rec[6], rec[7]})
		flows = append(flows, netflowV5Flow{
			src:     src,
			dst:     dst,
			packets: binary.BigEndian.Uint32(rec[16:20]),
			octets:  binary.BigEndian.Uint32(rec[20:24]),
			first:   binary.BigEndian.Uint32(rec[24:28]),
			last:    binary.BigEndian.Uint32(rec[28:32]),
			proto:   int(rec[38]),
		})
	}
	return unixSecs, flows, true
}

// storeNetflowAggregate upserts one day-level row (same SQL semantics as POST ingest).
func (s *Server) storeNetflowAggregate(ctx context.Context, tenantID, siteID, day, srcIP, dstIP string, proto int, bytesIn, bytesOut, flows int64) error {
	if srcIP == "" || net.ParseIP(srcIP) == nil || dstIP == "" || net.ParseIP(dstIP) == nil {
		return fmt.Errorf("netflow: invalid src/dst IP")
	}
	if bytesIn < 0 || bytesOut < 0 || flows < 0 {
		return fmt.Errorf("netflow: negative counters")
	}
	_, err := s.Store.DB.Exec(ctx, `
		INSERT INTO network_netflow_agg
		  (tenant_id, site_id, day, src_ip, dst_ip, proto, bytes_in, bytes_out, flows)
		VALUES (
		  NULLIF($1,'')::uuid,
		  NULLIF($2,'')::uuid,
		  $3::date,
		  $4::inet, $5::inet,
		  $6, $7, $8, $9
		)
		ON CONFLICT (tenant_id, site_id, day, src_ip, dst_ip, proto) DO UPDATE SET
		  bytes_in  = network_netflow_agg.bytes_in  + EXCLUDED.bytes_in,
		  bytes_out = network_netflow_agg.bytes_out + EXCLUDED.bytes_out,
		  flows     = network_netflow_agg.flows     + EXCLUDED.flows`,
		tenantID, siteID, day, srcIP, dstIP, proto, bytesIn, bytesOut, flows)
	return err
}