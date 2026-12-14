// Package dnstest provides an in-process DNS server for tests. It is
// only imported from _test.go files.
package dnstest

import (
	"net"
	"strings"
	"sync"
	"testing"

	mdns "github.com/miekg/dns"
)

// DNSServer is an in-process authoritative-style DNS server for tests. Zone
// records are given in presentation format, e.g.
// "example.com. 300 IN A 93.184.216.34".
type DNSServer struct {
	Addr string

	mu      sync.Mutex
	records map[string][]mdns.RR // key: lower fqdn + "/" + type
	names   map[string]bool
	Queries int
	srv     *mdns.Server
}

// NewDNSServer starts a UDP server on 127.0.0.1 with the given records.
func NewDNSServer(t testing.TB, records ...string) *DNSServer {
	t.Helper()
	s := &DNSServer{records: map[string][]mdns.RR{}, names: map[string]bool{}}
	for _, r := range records {
		s.Add(t, r)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s.Addr = pc.LocalAddr().String()
	started := make(chan struct{})
	s.srv = &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(s.handle), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = s.srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = s.srv.Shutdown() })
	return s
}

// Add adds a record in presentation format.
func (s *DNSServer) Add(t testing.TB, record string) {
	t.Helper()
	rr, err := mdns.NewRR(record)
	if err != nil {
		t.Fatalf("bad RR %q: %v", record, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.ToLower(rr.Header().Name)
	key := name + "/" + mdns.TypeToString[rr.Header().Rrtype]
	s.records[key] = append(s.records[key], rr)
	s.names[name] = true
}

func (s *DNSServer) handle(w mdns.ResponseWriter, req *mdns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Queries++
	m := new(mdns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	if len(req.Question) != 1 {
		m.Rcode = mdns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	// Follow CNAME chains like a recursive resolver would.
	for i := 0; i < 8; i++ {
		if rrs, ok := s.records[name+"/"+mdns.TypeToString[q.Qtype]]; ok {
			m.Answer = append(m.Answer, rrs...)
			break
		}
		if q.Qtype != mdns.TypeCNAME {
			if c, ok := s.records[name+"/CNAME"]; ok {
				m.Answer = append(m.Answer, c...)
				name = strings.ToLower(c[0].(*mdns.CNAME).Target)
				continue
			}
		}
		break
	}
	if len(m.Answer) == 0 {
		if !s.names[name] {
			m.Rcode = mdns.RcodeNameError
		} else if q.Qtype == mdns.TypeSOA {
			// Name exists below apex: put the closest SOA in authority.
			for n := name; n != ""; {
				if soa, ok := s.records[n+"/SOA"]; ok {
					m.Ns = append(m.Ns, soa...)
					break
				}
				i := strings.IndexByte(n, '.')
				if i < 0 || i == len(n)-1 {
					break
				}
				n = n[i+1:]
			}
		}
	}
	_ = w.WriteMsg(m)
}
