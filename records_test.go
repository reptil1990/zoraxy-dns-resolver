package main

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func buildSet(t *testing.T, recs ...Record) *recordSet {
	t.Helper()
	b := newRecordBuilder()
	for _, rec := range recs {
		if err := b.add(rec); err != nil {
			t.Fatalf("add %+v: %v", rec, err)
		}
	}
	return b.build()
}

func TestParseRecordInfersAddressFamily(t *testing.T) {
	for _, tc := range []struct {
		name string
		rec  Record
		want uint16
	}{
		{"legacy v4", Record{Host: "nas.example.com", IP: "192.168.1.20"}, dns.TypeA},
		{"legacy v6", Record{Host: "nas.example.com", IP: "fd00::20"}, dns.TypeAAAA},
		{"explicit A", Record{Type: "a", Host: "nas.example.com", IP: "192.168.1.20"}, dns.TypeA},
		{"explicit AAAA", Record{Type: "AAAA", Host: "nas.example.com", IP: "fd00::20"}, dns.TypeAAAA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parseRecord(tc.rec)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p.kind != tc.want {
				t.Fatalf("kind = %s, want %s", dns.TypeToString[p.kind], dns.TypeToString[tc.want])
			}
		})
	}
}

func TestParseRecordRejectsBadInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		rec  Record
	}{
		{"no host", Record{IP: "192.168.1.20"}},
		{"bad ip", Record{Host: "nas.example.com", IP: "not-an-ip"}},
		{"family mismatch", Record{Type: "AAAA", Host: "nas.example.com", IP: "192.168.1.20"}},
		{"a with v6", Record{Type: "A", Host: "nas.example.com", IP: "fd00::20"}},
		{"unknown type", Record{Type: "MX", Host: "example.com", Target: "mail.example.com"}},
		{"ptr without target", Record{Type: "PTR", Host: "192.168.1.20"}},
		{"ptr bad owner", Record{Type: "PTR", Host: "not an ip", Target: "nas.example.com"}},
		{"srv without target", Record{Type: "SRV", Host: "_ldap._tcp.example.com", Port: 389}},
		{"srv port too high", Record{Type: "SRV", Host: "_ldap._tcp.example.com", Port: 70000, Target: "dc.example.com"}},
		{"srv negative priority", Record{Type: "SRV", Host: "_ldap._tcp.example.com", Priority: -1, Port: 389, Target: "dc.example.com"}},
		{"host with space", Record{Host: "na s.example.com", IP: "192.168.1.20"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseRecord(tc.rec); err == nil {
				t.Fatalf("expected an error for %+v", tc.rec)
			}
		})
	}
}

func TestParseRecordPTROwner(t *testing.T) {
	fromIP, err := parseRecord(Record{Type: "PTR", Host: "192.168.1.20", Target: "nas.example.com."})
	if err != nil {
		t.Fatalf("from IP: %v", err)
	}
	if fromIP.name != "20.1.168.192.in-addr.arpa" {
		t.Fatalf("owner = %q", fromIP.name)
	}
	if fromIP.target != "nas.example.com." {
		t.Fatalf("target = %q, want a fully qualified name", fromIP.target)
	}

	fromArpa, err := parseRecord(Record{Type: "PTR", Host: "20.1.168.192.IN-ADDR.ARPA.", Target: "nas.example.com"})
	if err != nil {
		t.Fatalf("from arpa name: %v", err)
	}
	if fromArpa.name != fromIP.name {
		t.Fatalf("owner = %q, want %q", fromArpa.name, fromIP.name)
	}

	v6, err := parseRecord(Record{Type: "PTR", Host: "fd00::20", Target: "nas.example.com"})
	if err != nil {
		t.Fatalf("v6: %v", err)
	}
	want := "0.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa"
	if v6.name != want {
		t.Fatalf("owner = %q, want %q", v6.name, want)
	}
}

func TestParseRecordSRVNullTarget(t *testing.T) {
	p, err := parseRecord(Record{Type: "SRV", Host: "_ldap._tcp.example.com", Target: "."})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.srv.target != "." {
		t.Fatalf("target = %q, want the root label", p.srv.target)
	}
}

func TestRecordSetDeduplicatesAndCounts(t *testing.T) {
	rs := buildSet(t,
		Record{Host: "nas.example.com", IP: "192.168.1.20"},
		Record{Host: "NAS.example.com.", IP: "192.168.1.20"},
		Record{Type: "AAAA", Host: "nas.example.com", IP: "fd00::20"},
		Record{Type: "PTR", Host: "192.168.1.20", Target: "nas.example.com"},
		Record{Type: "PTR", Host: "192.168.1.20", Target: "nas.example.com"},
		Record{Type: "SRV", Host: "_ldap._tcp.example.com", Priority: 0, Weight: 5, Port: 389, Target: "dc.example.com"},
	)
	if rs.count != 4 {
		t.Fatalf("count = %d, want 4", rs.count)
	}
	addrs, ok := rs.lookupHost("nas.example.com")
	if !ok || len(addrs.v4) != 1 || len(addrs.v6) != 1 {
		t.Fatalf("addresses = %+v, ok = %v", addrs, ok)
	}
	if targets, ok := rs.lookupPTR("20.1.168.192.in-addr.arpa"); !ok || len(targets) != 1 {
		t.Fatalf("ptr targets = %v, ok = %v", targets, ok)
	}
	if targets, ok := rs.lookupSRV("_ldap._tcp.example.com"); !ok || len(targets) != 1 {
		t.Fatalf("srv targets = %v, ok = %v", targets, ok)
	}
}

func TestRecordSetWildcardPrefersMostSpecific(t *testing.T) {
	rs := buildSet(t,
		Record{Host: "*.example.com", IP: "192.168.1.10"},
		Record{Host: "*.apps.example.com", IP: "192.168.1.11"},
		Record{Host: "exact.apps.example.com", IP: "192.168.1.12"},
	)
	for _, tc := range []struct{ name, want string }{
		{"exact.apps.example.com", "192.168.1.12"},
		{"other.apps.example.com", "192.168.1.11"},
		{"thing.example.com", "192.168.1.10"},
	} {
		addrs, ok := rs.lookupHost(tc.name)
		if !ok || len(addrs.v4) != 1 || addrs.v4[0].String() != tc.want {
			t.Fatalf("%s resolved to %+v (ok=%v), want %s", tc.name, addrs, ok, tc.want)
		}
	}
	if _, ok := rs.lookupHost("example.com"); ok {
		t.Fatal("a wildcard must not match the bare domain")
	}
}

func TestRecordSetWildcardStopsAtCloserName(t *testing.T) {
	rs := buildSet(t,
		Record{Host: "*.intern.example.com", IP: "192.168.1.10"},
		Record{Host: "nas.intern.example.com", IP: "192.168.1.20"},
		Record{Host: "api.cluster.intern.example.com", IP: "192.168.1.30"},
		Record{Host: "*.apps.cluster.intern.example.com", IP: "192.168.1.31"},
		Record{Type: "SRV", Host: "_ldap._tcp.dir.intern.example.com", Port: 389, Target: "dc.intern.example.com"},
	)
	for _, tc := range []struct{ name, want string }{
		{"foo.intern.example.com", "192.168.1.10"},
		{"a.b.intern.example.com", "192.168.1.10"}, // nothing closer exists, so the wildcard spans labels
		{"route.apps.cluster.intern.example.com", "192.168.1.31"},
		{"nas.intern.example.com", "192.168.1.20"},
	} {
		addrs, ok := rs.lookupHost(tc.name)
		if !ok || len(addrs.v4) != 1 || addrs.v4[0].String() != tc.want {
			t.Fatalf("%s resolved to %+v (ok=%v), want %s", tc.name, addrs, ok, tc.want)
		}
	}
	for _, name := range []string{
		"quay.io.cluster.intern.example.com", // search-list expansion under a sub-domain that has records
		"cluster.intern.example.com",         // the empty non-terminal itself
		"x.nas.intern.example.com",           // below an exact host
		"foo.dir.intern.example.com",         // below an SRV owner's ancestor
	} {
		if addrs, ok := rs.lookupHost(name); ok {
			t.Fatalf("%s resolved to %+v, want no local answer (closer name blocks the wildcard)", name, addrs)
		}
	}
}

func TestRecordBuilderHasHost(t *testing.T) {
	b := newRecordBuilder()
	if err := b.add(Record{Host: "nas.example.com", IP: "192.168.1.20"}); err != nil {
		t.Fatal(err)
	}
	if !b.hasHost("NAS.example.com.") {
		t.Fatal("hasHost should normalize the name it is given")
	}
	if b.hasHost("other.example.com") {
		t.Fatal("unexpected host")
	}
	if b.hasHost("*.example.com") {
		t.Fatal("a wildcard is not an exact host")
	}
}

func TestValidateRecordsReportsPosition(t *testing.T) {
	err := validateRecords([]Record{
		{Host: "ok.example.com", IP: "192.168.1.20"},
		{Host: "bad.example.com", IP: "nope"},
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if got := err.Error(); got[:9] != "record 2:" {
		t.Fatalf("error = %q, want it to name record 2", got)
	}
}

func TestHostAddrsRejectsDuplicates(t *testing.T) {
	var h hostAddrs
	if !h.add(net.ParseIP("192.168.1.20")) {
		t.Fatal("first address should be new")
	}
	if h.add(net.ParseIP("::ffff:192.168.1.20")) {
		t.Fatal("v4-mapped form of the same address should be a duplicate")
	}
	if len(h.v4) != 1 || len(h.v6) != 0 {
		t.Fatalf("addresses = %+v", h)
	}
}
