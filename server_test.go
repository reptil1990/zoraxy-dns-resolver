package main

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startTestResolver serves the given records on a loopback UDP socket and
// returns its address.
func startTestResolver(t *testing.T, recs ...Record) (string, *stats) {
	t.Helper()
	logOut = io.Discard

	store := &configStore{cfg: Config{DNSPort: 0, Upstreams: nil, StaticRecords: recs}, path: t.TempDir() + "/config.json"}
	r := newRecords(store, nil)
	b := newRecordBuilder()
	for _, rec := range recs {
		if err := b.add(rec); err != nil {
			t.Fatalf("add %+v: %v", rec, err)
		}
	}
	r.set.Store(b.build())

	st := newStats(time.Now())
	res := &resolver{cfg: store, cache: newCache(), recs: r, stats: st}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: res}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not start")
	}
	return pc.LocalAddr().String(), st
}

func ask(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	resp, _, err := c.Exchange(req, addr)
	if err != nil {
		t.Fatalf("exchange %s %s: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

func TestServeDNSOverUDP(t *testing.T) {
	addr, st := startTestResolver(t,
		Record{Host: "nas.example.com", IP: "192.168.1.20"},
		Record{Type: "PTR", Host: "192.168.1.20", Target: "nas.example.com"},
		Record{Type: "SRV", Host: "_ldap._tcp.example.com", Priority: 0, Weight: 5, Port: 389, Target: "nas.example.com"},
	)

	resp := ask(t, addr, "nas.example.com", dns.TypeA)
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.168.1.20" {
		t.Fatalf("A answer = %v", resp.Answer)
	}

	resp = ask(t, addr, "20.1.168.192.in-addr.arpa", dns.TypePTR)
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.PTR).Ptr != "nas.example.com." {
		t.Fatalf("PTR answer = %v", resp.Answer)
	}

	resp = ask(t, addr, "_ldap._tcp.example.com", dns.TypeSRV)
	if len(resp.Answer) != 1 {
		t.Fatalf("SRV answer = %v", resp.Answer)
	}
	srv := resp.Answer[0].(*dns.SRV)
	if srv.Port != 389 || srv.Target != "nas.example.com." {
		t.Fatalf("SRV = %v", srv)
	}
	if len(resp.Extra) != 1 {
		t.Fatalf("expected the target address in the additional section, got %v", resp.Extra)
	}

	snap := st.snapshot(time.Now())
	if snap.Local != 3 || snap.Total != 3 {
		t.Fatalf("stats = %+v", snap)
	}
	types := map[string]int64{}
	for _, e := range snap.QueryTypes {
		types[e.Name] = e.Count
	}
	if types["PTR"] != 1 || types["SRV"] != 1 || types["A"] != 1 {
		t.Fatalf("query types = %v", types)
	}
}
