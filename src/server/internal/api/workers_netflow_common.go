package api

// Shared site resolution and aggregate ingestion for NetFlow v5, IPFIX, and sFlow collectors.

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
)

// netflowNormalizedFlow is a protocol-neutral flow record for network_netflow_agg.
type netflowNormalizedFlow struct {
	src, dst netip.Addr
	proto    int
	packets  uint64
	octets   uint64
}

type netflowSiteMatch struct {
	tenantID, siteID string
	matcher          *ipallow.Matcher
}

type netflowSiteResolver struct {
	s             *Server
	ctx           context.Context
	defaultTenant string
	mu            sync.RWMutex
	cache         []netflowSiteMatch
	loaded        time.Time
}

func (s *Server) newNetflowSiteResolver(ctx context.Context, defaultTenant string) *netflowSiteResolver {
	return &netflowSiteResolver{s: s, ctx: ctx, defaultTenant: defaultTenant}
}

func (r *netflowSiteResolver) loadSites() []netflowSiteMatch {
	r.mu.RLock()
	if time.Since(r.loaded) < 2*time.Minute && r.cache != nil {
		out := r.cache
		r.mu.RUnlock()
		return out
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.loaded) < 2*time.Minute && r.cache != nil {
		return r.cache
	}
	rows, err := r.s.Store.DB.Query(r.ctx, `
		SELECT id::text, tenant_id::text, cidrs
		FROM network_sites
		WHERE enabled`)
	if err != nil {
		slog.Debug("netflow site cache", "err", err)
		return r.cache
	}
	defer rows.Close()
	var next []netflowSiteMatch
	for rows.Next() {
		var siteID, tenantID string
		var cidrs []string
		if err := rows.Scan(&siteID, &tenantID, &cidrs); err != nil {
			continue
		}
		var prefixes []netip.Prefix
		for _, c := range cidrs {
			p, err := ipallow.ParseCIDR(c)
			if err != nil {
				continue
			}
			prefixes = append(prefixes, p)
		}
		if len(prefixes) == 0 {
			continue
		}
		next = append(next, netflowSiteMatch{
			tenantID: tenantID,
			siteID:   siteID,
			matcher:  ipallow.NewMatcher(prefixes),
		})
	}
	r.cache = next
	r.loaded = time.Now()
	return r.cache
}

func matchNetflowSite(ip netip.Addr, sites []netflowSiteMatch) (tenantID, siteID string) {
	if !ip.IsValid() {
		return "", ""
	}
	ip = ip.Unmap()
	for _, sm := range sites {
		if sm.matcher.Contains(ip) {
			return sm.tenantID, sm.siteID
		}
	}
	return "", ""
}

func (r *netflowSiteResolver) resolveScope(exporter, flowSrc netip.Addr) (tenantID, siteID string) {
	sites := r.loadSites()
	if t, sid := matchNetflowSite(exporter, sites); sid != "" {
		return t, sid
	}
	if t, sid := matchNetflowSite(flowSrc, sites); sid != "" {
		return t, sid
	}
	if r.defaultTenant != "" {
		return r.defaultTenant, ""
	}
	return "", ""
}

func udpPeerAddr(src net.Addr) netip.Addr {
	if udp, ok := src.(*net.UDPAddr); ok && udp.IP != nil {
		if a, err := netip.ParseAddr(udp.IP.String()); err == nil {
			return a
		}
	}
	return netip.Addr{}
}

// storeNetflowFlows buckets normalized flows by day/tenant/site and upserts aggregates.
func (s *Server) storeNetflowFlows(ctx context.Context, resolver *netflowSiteResolver, exporter netip.Addr, unixSec uint32, flows []netflowNormalizedFlow, logPrefix string) {
	if len(flows) == 0 {
		return
	}
	day := time.Unix(int64(unixSec), 0).UTC().Format("2006-01-02")
	buckets := map[netflowAggKey]struct {
		bytesIn, bytesOut, flowCount int64
	}{}
	for _, fl := range flows {
		if !fl.src.IsValid() || !fl.dst.IsValid() {
			continue
		}
		tenantID, siteID := resolver.resolveScope(exporter, fl.src)
		key := netflowAggKey{
			tenantID: tenantID,
			siteID:   siteID,
			day:      day,
			src:      fl.src.String(),
			dst:      fl.dst.String(),
			proto:    fl.proto,
		}
		b := buckets[key]
		b.bytesIn += int64(fl.octets)
		pkts := int64(fl.packets)
		if pkts < 1 {
			pkts = 1
		}
		b.flowCount += pkts
		buckets[key] = b
	}
	for key, ctr := range buckets {
		if key.tenantID == "" {
			slog.Debug(logPrefix+" skip aggregate: no tenant (set ARNET_NETFLOW_TENANT or site CIDR)")
			continue
		}
		if err := s.storeNetflowAggregate(ctx, key.tenantID, key.siteID, key.day,
			key.src, key.dst, key.proto, ctr.bytesIn, ctr.bytesOut, ctr.flowCount); err != nil {
			slog.Debug(logPrefix+" aggregate store", "err", err)
		}
	}
}