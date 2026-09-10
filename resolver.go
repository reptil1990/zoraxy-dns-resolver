package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const localRecordTTL = 60

type resolver struct {
	cfg   *configStore
	cache *dnsCache
	recs  *records
	stats *stats
}

// ServeDNS handles a single query: local record → cache → forward to upstream.
func (r *resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) == 0 {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}

	q := req.Question[0]
	cfg := r.cfg.get()
	r.stats.record(clientIP(w.RemoteAddr()), dns.TypeToString[q.Qtype])

	if m := localAnswer(req, q, r.recs.snapshot()); m != nil {
		sizeForClient(w, req, m)
		r.stats.markLocal()
		_ = w.WriteMsg(m)
		return
	}

	now := time.Now()
	if cached := r.cache.get(q, now); cached != nil {
		cached.Id = req.Id
		r.stats.markCached()
		_ = w.WriteMsg(cached)
		return
	}

	resp, err := r.forward(req, cfg, w.RemoteAddr().Network())
	if err != nil || resp == nil {
		r.stats.markError()
		m := new(dns.Msg)
		m.SetReply(req)
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}

	r.cache.set(q, resp, now)
	r.stats.markForwarded()
	resp.Id = req.Id
	_ = w.WriteMsg(resp)
}

func header(name string, rrtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: localRecordTTL}
}

// addrRRs renders the A and AAAA records of a local name, filtered by qtype.
// dns.TypeANY yields both families.
func addrRRs(name string, addrs *hostAddrs, qtype uint16) []dns.RR {
	var out []dns.RR
	if qtype == dns.TypeA || qtype == dns.TypeANY {
		for _, ip := range addrs.v4 {
			out = append(out, &dns.A{Hdr: header(name, dns.TypeA), A: ip})
		}
	}
	if qtype == dns.TypeAAAA || qtype == dns.TypeANY {
		for _, ip := range addrs.v6 {
			out = append(out, &dns.AAAA{Hdr: header(name, dns.TypeAAAA), AAAA: ip})
		}
	}
	return out
}

// localAnswer builds an authoritative reply for a name held in the local
// record set, covering A, AAAA, PTR and SRV. It returns nil when no local
// record owns the name, which sends the query on to the upstream resolver.
// A known name queried for a type it does not have gets an empty NOERROR
// (NODATA) so the name is not leaked upstream.
func localAnswer(req *dns.Msg, q dns.Question, rs *recordSet) *dns.Msg {
	if q.Qclass != dns.ClassINET {
		return nil
	}
	name := normalizeDomain(q.Name)
	addrs, hasAddrs := rs.lookupHost(name)
	ptrs, hasPTR := rs.lookupPTR(name)
	srvs, hasSRV := rs.lookupSRV(name)
	if !hasAddrs && !hasPTR && !hasSRV {
		return nil
	}

	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true

	if hasAddrs {
		m.Answer = append(m.Answer, addrRRs(q.Name, addrs, q.Qtype)...)
	}
	if hasPTR && (q.Qtype == dns.TypePTR || q.Qtype == dns.TypeANY) {
		for _, t := range ptrs {
			m.Answer = append(m.Answer, &dns.PTR{Hdr: header(q.Name, dns.TypePTR), Ptr: t})
		}
	}
	if hasSRV && (q.Qtype == dns.TypeSRV || q.Qtype == dns.TypeANY) {
		for _, t := range srvs {
			m.Answer = append(m.Answer, &dns.SRV{
				Hdr:      header(q.Name, dns.TypeSRV),
				Priority: t.priority,
				Weight:   t.weight,
				Port:     t.port,
				Target:   t.target,
			})
		}
		m.Extra = append(m.Extra, srvAdditional(rs, srvs)...)
	}
	return m
}

// srvAdditional resolves SRV targets that are themselves local names, sparing
// the client a second round trip. Unknown targets are simply left out.
func srvAdditional(rs *recordSet, targets []srvTarget) []dns.RR {
	var out []dns.RR
	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		name := normalizeDomain(t.target)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		if addrs, ok := rs.lookupHost(name); ok {
			out = append(out, addrRRs(t.target, addrs, dns.TypeANY)...)
		}
	}
	return out
}

// sizeForClient trims a locally generated reply to what the transport and the
// client's EDNS0 buffer can carry, setting TC so a UDP client retries on TCP.
func sizeForClient(w dns.ResponseWriter, req, m *dns.Msg) {
	if _, isUDP := w.RemoteAddr().(*net.UDPAddr); !isUDP {
		m.Truncate(dns.MaxMsgSize)
		return
	}
	size := dns.MinMsgSize
	if opt := req.IsEdns0(); opt != nil {
		if adv := int(opt.UDPSize()); adv > size {
			size = adv
		}
		if size > dns.MaxMsgSize {
			size = dns.MaxMsgSize
		}
		m.SetEdns0(uint16(size), false)
	}
	m.Truncate(size)
}

func (r *resolver) forward(req *dns.Msg, cfg Config, network string) (*dns.Msg, error) {
	if network != "tcp" {
		network = "udp"
	}
	client := &dns.Client{Net: network, Timeout: 5 * time.Second}

	var lastErr error
	for _, up := range cfg.Upstreams {
		up = ensureDNSPort(up)
		if up == "" {
			continue
		}
		resp, _, err := client.Exchange(req, up)
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream configured")
	}
	return nil, lastErr
}

func clientIP(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func ensureDNSPort(up string) string {
	up = strings.TrimSpace(up)
	if up == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(up); err != nil {
		return net.JoinHostPort(up, "53")
	}
	return up
}

// dnsManager owns the UDP and TCP listeners and can rebind them on a port change.
type dnsManager struct {
	mu      sync.Mutex
	handler dns.Handler
	port    int
	udp     *dns.Server
	tcp     *dns.Server
}

func (m *dnsManager) apply(port int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.udp != nil && m.port == port {
		return nil
	}
	if m.udp != nil {
		_ = m.udp.Shutdown()
		m.udp = nil
	}
	if m.tcp != nil {
		_ = m.tcp.Shutdown()
		m.tcp = nil
	}

	addr := ":" + strconv.Itoa(port)
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		return err
	}

	udp := &dns.Server{PacketConn: pc, Handler: m.handler}
	tcp := &dns.Server{Listener: l, Handler: m.handler}
	go func() {
		if e := udp.ActivateAndServe(); e != nil {
			fmt.Fprintln(logOut, "dns udp:", e)
		}
	}()
	go func() {
		if e := tcp.ActivateAndServe(); e != nil {
			fmt.Fprintln(logOut, "dns tcp:", e)
		}
	}()

	m.udp, m.tcp, m.port = udp, tcp, port
	fmt.Fprintf(logOut, "DNS server listening on %s (udp/tcp)\n", addr)
	return nil
}
