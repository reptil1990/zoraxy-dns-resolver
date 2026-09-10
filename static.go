package main

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// Static record type names accepted in the config and the UI.
const (
	recTypeA    = "A"
	recTypeAAAA = "AAAA"
	recTypePTR  = "PTR"
	recTypeSRV  = "SRV"
)

// hostAddrs holds the addresses of one internal name, split by family so a
// query is answered without re-inspecting every address.
type hostAddrs struct {
	v4 []net.IP
	v6 []net.IP
}

func containsIP(list []net.IP, ip net.IP) bool {
	for _, have := range list {
		if have.Equal(ip) {
			return true
		}
	}
	return false
}

// add stores ip in the matching family, reporting whether it was new.
func (h *hostAddrs) add(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		if containsIP(h.v4, ip4) {
			return false
		}
		h.v4 = append(h.v4, ip4)
		return true
	}
	ip16 := ip.To16()
	if ip16 == nil || containsIP(h.v6, ip16) {
		return false
	}
	h.v6 = append(h.v6, ip16)
	return true
}

// srvTarget is the RDATA of one SRV record. target is a fully qualified name.
type srvTarget struct {
	priority uint16
	weight   uint16
	port     uint16
	target   string
}

// parsedRecord is a validated static record ready to enter a recordSet.
type parsedRecord struct {
	kind   uint16 // dns.TypeA, dns.TypeAAAA, dns.TypePTR or dns.TypeSRV
	name   string // owner name, lowercased and without a trailing dot
	ip     net.IP // A/AAAA
	target string // PTR target, fully qualified
	srv    srvTarget
}

// validName rejects names the DNS libraries would accept but that only ever
// arrive here through a typo, such as embedded whitespace or empty labels.
func validName(name string) bool {
	if name == "" || strings.ContainsAny(name, " \t\r\n/") {
		return false
	}
	if _, ok := dns.IsDomainName(name); !ok {
		return false
	}
	return true
}

// ptrOwner turns the owner side of a PTR record into a reverse zone name. It
// accepts either an IP address (192.168.1.20) or an already-reversed name
// (20.1.168.192.in-addr.arpa).
func ptrOwner(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		arpa, err := dns.ReverseAddr(ip.String())
		if err != nil {
			return "", err
		}
		return normalizeDomain(arpa), nil
	}
	if !validName(host) {
		return "", fmt.Errorf("%q is neither an IP address nor a valid name", host)
	}
	return host, nil
}

func parsePort(v int, field string) (uint16, error) {
	if v < 0 || v > 65535 {
		return 0, fmt.Errorf("%s %d out of range 0-65535", field, v)
	}
	return uint16(v), nil
}

// parseRecord validates one configured record. An empty Type keeps the
// original "host → IP" behaviour and picks A or AAAA from the address family.
func parseRecord(rec Record) (parsedRecord, error) {
	var p parsedRecord
	host := normalizeDomain(rec.Host)
	if host == "" {
		return p, fmt.Errorf("missing host")
	}
	kind := strings.ToUpper(strings.TrimSpace(rec.Type))
	target := normalizeDomain(rec.Target)

	switch kind {
	case "", recTypeA, recTypeAAAA:
		ipStr := strings.TrimSpace(rec.IP)
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return p, fmt.Errorf("%s: %q is not an IP address", host, ipStr)
		}
		name := host
		if strings.HasPrefix(name, "*.") {
			name = name[2:]
			if name == "" {
				return p, fmt.Errorf("wildcard %q has no domain", host)
			}
		}
		if !validName(name) {
			return p, fmt.Errorf("%q is not a valid hostname", rec.Host)
		}
		isV4 := ip.To4() != nil
		if kind == recTypeA && !isV4 {
			return p, fmt.Errorf("%s: A record needs an IPv4 address, got %q", host, ipStr)
		}
		if kind == recTypeAAAA && isV4 {
			return p, fmt.Errorf("%s: AAAA record needs an IPv6 address, got %q", host, ipStr)
		}
		p.kind = dns.TypeA
		if !isV4 {
			p.kind = dns.TypeAAAA
		}
		p.name, p.ip = host, ip

	case recTypePTR:
		owner, err := ptrOwner(host)
		if err != nil {
			return p, fmt.Errorf("PTR %s: %v", rec.Host, err)
		}
		if target == "" {
			return p, fmt.Errorf("PTR %s: missing target", rec.Host)
		}
		if !validName(target) {
			return p, fmt.Errorf("PTR %s: %q is not a valid target name", rec.Host, rec.Target)
		}
		p.kind, p.name, p.target = dns.TypePTR, owner, dns.Fqdn(target)

	case recTypeSRV:
		if !validName(host) {
			return p, fmt.Errorf("SRV %q is not a valid service name", rec.Host)
		}
		// RFC 2782 uses a lone "." to say the service is unavailable here.
		if target == "" && strings.TrimSpace(rec.Target) != "." {
			return p, fmt.Errorf("SRV %s: missing target", rec.Host)
		}
		if target != "" && !validName(target) {
			return p, fmt.Errorf("SRV %s: %q is not a valid target name", rec.Host, rec.Target)
		}
		prio, err := parsePort(rec.Priority, "priority")
		if err != nil {
			return p, fmt.Errorf("SRV %s: %v", rec.Host, err)
		}
		weight, err := parsePort(rec.Weight, "weight")
		if err != nil {
			return p, fmt.Errorf("SRV %s: %v", rec.Host, err)
		}
		port, err := parsePort(rec.Port, "port")
		if err != nil {
			return p, fmt.Errorf("SRV %s: %v", rec.Host, err)
		}
		p.kind, p.name = dns.TypeSRV, host
		p.srv = srvTarget{priority: prio, weight: weight, port: port, target: dns.Fqdn(target)}

	default:
		return p, fmt.Errorf("%s: unknown record type %q (use A, AAAA, PTR or SRV)", rec.Host, rec.Type)
	}
	return p, nil
}

// validateRecords reports the first configured record that cannot be used, so
// a bad entry is refused on save instead of silently disappearing.
func validateRecords(recs []Record) error {
	for i, rec := range recs {
		if _, err := parseRecord(rec); err != nil {
			return fmt.Errorf("record %d: %v", i+1, err)
		}
	}
	return nil
}

// recordBuilder accumulates records and freezes them into a recordSet.
type recordBuilder struct {
	exact    map[string]*hostAddrs
	wildcard map[string]*hostAddrs // keyed by the suffix behind "*."
	names    map[string]struct{}   // owner names plus their ancestors
	ptr      map[string][]string
	srv      map[string][]srvTarget
	count    int
}

func newRecordBuilder() *recordBuilder {
	return &recordBuilder{
		exact:    map[string]*hostAddrs{},
		wildcard: map[string]*hostAddrs{},
		names:    map[string]struct{}{},
		ptr:      map[string][]string{},
		srv:      map[string][]srvTarget{},
	}
}

// noteName records an owner name and every ancestor above it, so a lookup can
// tell an empty non-terminal (a name that exists only because records live
// below it) from a name that does not exist at all. For a wildcard the owner
// is the domain behind "*.".
func (b *recordBuilder) noteName(name string) {
	name = strings.TrimPrefix(name, "*.")
	for name != "" {
		b.names[name] = struct{}{}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return
		}
		name = name[i+1:]
	}
}

// hasHost reports whether an address record already exists for this exact name.
func (b *recordBuilder) hasHost(name string) bool {
	_, ok := b.exact[normalizeDomain(name)]
	return ok
}

func (b *recordBuilder) addrsFor(name string) *hostAddrs {
	if strings.HasPrefix(name, "*.") {
		suffix := name[2:]
		a := b.wildcard[suffix]
		if a == nil {
			a = &hostAddrs{}
			b.wildcard[suffix] = a
		}
		return a
	}
	a := b.exact[name]
	if a == nil {
		a = &hostAddrs{}
		b.exact[name] = a
	}
	return a
}

// addHost adds a plain "name → IP" mapping, used for auto-synced proxy hosts.
func (b *recordBuilder) addHost(host, ip string) error {
	return b.add(Record{Host: host, IP: ip})
}

func (b *recordBuilder) add(rec Record) error {
	p, err := parseRecord(rec)
	if err != nil {
		return err
	}
	b.noteName(p.name)
	switch p.kind {
	case dns.TypeA, dns.TypeAAAA:
		if b.addrsFor(p.name).add(p.ip) {
			b.count++
		}
	case dns.TypePTR:
		for _, have := range b.ptr[p.name] {
			if have == p.target {
				return nil
			}
		}
		b.ptr[p.name] = append(b.ptr[p.name], p.target)
		b.count++
	case dns.TypeSRV:
		for _, have := range b.srv[p.name] {
			if have == p.srv {
				return nil
			}
		}
		b.srv[p.name] = append(b.srv[p.name], p.srv)
		b.count++
	}
	return nil
}

func (b *recordBuilder) build() *recordSet {
	// Wildcards need no ordering: lookupHost walks the query name upwards and
	// so meets the most specific one first.
	rs := &recordSet{exact: b.exact, wildcard: b.wildcard, names: b.names, ptr: b.ptr, srv: b.srv, count: b.count}
	for _, targets := range rs.srv {
		sort.Slice(targets, func(i, j int) bool {
			if targets[i].priority != targets[j].priority {
				return targets[i].priority < targets[j].priority
			}
			if targets[i].port != targets[j].port {
				return targets[i].port < targets[j].port
			}
			return targets[i].target < targets[j].target
		})
	}
	return rs
}
