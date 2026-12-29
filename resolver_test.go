package main

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func query(name string, qtype uint16) (*dns.Msg, dns.Question) {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	return req, req.Question[0]
}

func testSet(t *testing.T) *recordSet {
	t.Helper()
	return buildSet(t,
		Record{Host: "nas.example.com", IP: "192.168.1.20"},
		Record{Type: "AAAA", Host: "nas.example.com", IP: "fd00::20"},
		Record{Host: "dc.example.com", IP: "192.168.1.30"},
		Record{Type: "PTR", Host: "192.168.1.20", Target: "nas.example.com"},
		Record{Type: "SRV", Host: "_ldap._tcp.example.com", Priority: 10, Weight: 5, Port: 389, Target: "dc.example.com"},
		Record{Type: "SRV", Host: "_ldap._tcp.example.com", Priority: 0, Weight: 5, Port: 636, Target: "elsewhere.invalid"},
	)
}

func TestLocalAnswerForwardsUnknownNames(t *testing.T) {
	rs := testSet(t)
	req, q := query("other.example.com", dns.TypeA)
	if m := localAnswer(req, q, rs); m != nil {
		t.Fatalf("unknown name should be forwarded, got %v", m)
	}
}

func TestLocalAnswerAddresses(t *testing.T) {
	rs := testSet(t)

	req, q := query("nas.example.com", dns.TypeA)
	m := localAnswer(req, q, rs)
	if m == nil || len(m.Answer) != 1 {
		t.Fatalf("A answer = %v", m)
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.ParseIP("192.168.1.20")) {
		t.Fatalf("answer = %v", m.Answer[0])
	}
	if !m.Authoritative {
		t.Fatal("local answers must be authoritative")
	}

	req, q = query("nas.example.com", dns.TypeAAAA)
	m = localAnswer(req, q, rs)
	if m == nil || len(m.Answer) != 1 {
		t.Fatalf("AAAA answer = %v", m)
	}
	if _, ok := m.Answer[0].(*dns.AAAA); !ok {
		t.Fatalf("answer = %v", m.Answer[0])
	}
}

func TestLocalAnswerNoDataForKnownName(t *testing.T) {
	rs := testSet(t)
	// dc.example.com has only an A record; the AAAA query must stay local.
	req, q := query("dc.example.com", dns.TypeAAAA)
	m := localAnswer(req, q, rs)
	if m == nil {
		t.Fatal("a known name must not leak upstream")
	}
	if len(m.Answer) != 0 || m.Rcode != dns.RcodeSuccess {
		t.Fatalf("want empty NOERROR, got rcode %s with %d answers", dns.RcodeToString[m.Rcode], len(m.Answer))
	}
}

func TestLocalAnswerPTR(t *testing.T) {
	rs := testSet(t)
	req, q := query("20.1.168.192.in-addr.arpa", dns.TypePTR)
	m := localAnswer(req, q, rs)
	if m == nil || len(m.Answer) != 1 {
		t.Fatalf("PTR answer = %v", m)
	}
	ptr, ok := m.Answer[0].(*dns.PTR)
	if !ok || ptr.Ptr != "nas.example.com." {
		t.Fatalf("answer = %v", m.Answer[0])
	}
	if ptr.Hdr.Name != q.Name {
		t.Fatalf("owner = %q, want the queried name %q", ptr.Hdr.Name, q.Name)
	}

	// The same reverse name asked for A is NODATA, not a forward.
	req, q = query("20.1.168.192.in-addr.arpa", dns.TypeA)
	if m := localAnswer(req, q, rs); m == nil || len(m.Answer) != 0 {
		t.Fatalf("want NODATA, got %v", m)
	}
}

func TestLocalAnswerSRVSortedWithAdditional(t *testing.T) {
	rs := testSet(t)
	req, q := query("_ldap._tcp.example.com", dns.TypeSRV)
	m := localAnswer(req, q, rs)
	if m == nil || len(m.Answer) != 2 {
		t.Fatalf("SRV answer = %v", m)
	}
	first, ok := m.Answer[0].(*dns.SRV)
	if !ok {
		t.Fatalf("answer = %v", m.Answer[0])
	}
	if first.Priority != 0 || first.Port != 636 {
		t.Fatalf("lowest priority should come first, got %v", first)
	}
	second := m.Answer[1].(*dns.SRV)
	if second.Target != "dc.example.com." || second.Port != 389 {
		t.Fatalf("second target = %v", second)
	}
	// Only the locally known target gets an additional address record.
	if len(m.Extra) != 1 {
		t.Fatalf("additional = %v", m.Extra)
	}
	extra, ok := m.Extra[0].(*dns.A)
	if !ok || extra.Hdr.Name != "dc.example.com." {
		t.Fatalf("additional = %v", m.Extra[0])
	}
}

func TestLocalAnswerANYReturnsEveryType(t *testing.T) {
	rs := testSet(t)
	req, q := query("nas.example.com", dns.TypeANY)
	m := localAnswer(req, q, rs)
	if m == nil || len(m.Answer) != 2 {
		t.Fatalf("ANY answer = %v", m)
	}
}

func TestLocalAnswerIgnoresOtherClasses(t *testing.T) {
	rs := testSet(t)
	req := new(dns.Msg)
	req.SetQuestion("nas.example.com.", dns.TypeA)
	req.Question[0].Qclass = dns.ClassCHAOS
	if m := localAnswer(req, req.Question[0], rs); m != nil {
		t.Fatal("non-INET classes should be forwarded")
	}
}

// fakeWriter is a dns.ResponseWriter that only reports a remote address.
type fakeWriter struct {
	dns.ResponseWriter
	remote net.Addr
}

func (f fakeWriter) RemoteAddr() net.Addr { return f.remote }

func manyAnswers(n int) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("big.example.com.", dns.TypeA)
	m.Response = true
	for i := 0; i < n; i++ {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: header("big.example.com.", dns.TypeA),
			A:   net.IPv4(10, byte(i>>8), byte(i), 1).To4(),
		})
	}
	return m
}

func TestSizeForClientTruncatesUDP(t *testing.T) {
	req, _ := query("big.example.com", dns.TypeA)
	m := manyAnswers(60)
	w := fakeWriter{remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5300}}

	sizeForClient(w, req, m)
	if !m.Truncated {
		t.Fatal("an oversized UDP reply must set TC")
	}
	if m.Len() > dns.MinMsgSize {
		t.Fatalf("reply is %d bytes, want at most %d", m.Len(), dns.MinMsgSize)
	}
}

func TestSizeForClientHonorsEDNS0Buffer(t *testing.T) {
	req, _ := query("big.example.com", dns.TypeA)
	req.SetEdns0(4096, false)
	m := manyAnswers(60)
	w := fakeWriter{remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5300}}

	sizeForClient(w, req, m)
	if m.Truncated {
		t.Fatal("a 4096-byte buffer fits this reply")
	}
	if len(m.Answer) != 60 {
		t.Fatalf("answers = %d, want all 60 kept", len(m.Answer))
	}
	if m.IsEdns0() == nil {
		t.Fatal("an EDNS0 query should get an OPT record back")
	}
}

func TestSizeForClientKeepsTCPRepliesWhole(t *testing.T) {
	req, _ := query("big.example.com", dns.TypeA)
	m := manyAnswers(60)
	w := fakeWriter{remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5300}}

	sizeForClient(w, req, m)
	if m.Truncated || len(m.Answer) != 60 {
		t.Fatalf("TCP reply truncated=%v answers=%d", m.Truncated, len(m.Answer))
	}
}
