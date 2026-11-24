package dnsd

import (
	"context"
	"encoding/hex"
	"io"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/corvad/warpstack/internal/cortical/metrics"
)

const (
	serverUDPSize = 1232
	plainUDPSize  = 512
	maxCNAMEHops  = 8
)

type Handler struct {
	dir      string
	nodeName string
	store    atomic.Pointer[Store]
	limiter  *limiter
}

func NewHandler(dir, nodeName string) (*Handler, error) {
	h := &Handler{dir: dir, nodeName: nodeName, limiter: newLimiter(limitInterval, limitBurst)}
	if err := h.Reload(); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *Handler) Reload() error {
	s, err := LoadDir(h.dir)
	if err != nil {
		return err
	}
	h.store.Store(s)
	return nil
}

func (h *Handler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	if err := r.Unpack(); err != nil {
		return
	}
	if len(r.Question) != 1 {
		return
	}
	qname, qtype := dnsutil.Question(r)
	udp := w.RemoteAddr().Network() == "udp"
	verdict := allowed
	if udp {
		if src, err := netip.ParseAddrPort(w.RemoteAddr().String()); err == nil {
			verdict = h.limiter.check(src.Addr(), time.Now())
		}
		if verdict == dropped {
			metrics.DNSLimited()
			return
		}
	}
	edns := r.UDPSize > 0
	clientSize := int(r.UDPSize)
	wantNSID := false
	for _, rr := range r.Pseudo {
		if _, ok := rr.(*dns.NSID); ok {
			wantNSID = true
		}
	}

	dnsutil.SetReply(r)
	r.Answer, r.Ns, r.Extra, r.Pseudo = nil, nil, nil, nil
	r.RecursionAvailable = false
	r.AuthenticatedData = false
	r.Security = false
	r.UDPSize = 0
	if edns {
		r.UDPSize = serverUDPSize
		if wantNSID {
			r.Pseudo = []dns.RR{&dns.NSID{Nsid: hex.EncodeToString([]byte(h.nodeName))}}
		}
	}

	if verdict == slipped {
		metrics.DNSLimited()
		r.Truncated = true
		if err := r.Pack(); err != nil {
			return
		}
		io.Copy(w, r)
		return
	}

	h.answer(r, dnsutil.Canonical(qname), qtype, udp)

	if err := r.Pack(); err != nil {
		return
	}
	if udp {
		limit := plainUDPSize
		if edns {
			limit = max(plainUDPSize, min(clientSize, serverUDPSize))
		}
		if len(r.Data) > limit {
			r.Answer, r.Ns, r.Extra = nil, nil, nil
			r.Truncated = true
			if err := r.Pack(); err != nil {
				return
			}
		}
	}
	metrics.DNSResponse(w.RemoteAddr().Network(), int(r.Rcode))
	io.Copy(w, r)
}

func (h *Handler) answer(m *dns.Msg, name string, qtype uint16, minimalANY bool) {
	zone := h.store.Load().find(name)
	if zone == nil {
		m.Rcode = dns.RcodeRefused
		return
	}
	m.Authoritative = true
	for hop := 0; hop < maxCNAMEHops; hop++ {
		sets, exists := zone.lookup(name)
		if qtype == dns.TypeANY && len(sets) > 0 {
			types := make([]uint16, 0, len(sets))
			for t := range sets {
				types = append(types, t)
			}
			slices.Sort(types)
			if minimalANY {
				types = types[:1]
			}
			for _, t := range types {
				m.Answer = append(m.Answer, sets[t]...)
			}
			return
		}
		if rrs := sets[qtype]; len(rrs) > 0 {
			m.Answer = append(m.Answer, rrs...)
			return
		}
		if cnames := sets[dns.TypeCNAME]; len(cnames) > 0 {
			m.Answer = append(m.Answer, cnames...)
			cname, ok := cnames[0].(*dns.CNAME)
			if !ok {
				return
			}
			target := dnsutil.Canonical(cname.Target)
			if !zone.contains(target) {
				return
			}
			name = target
			continue
		}
		if len(m.Answer) > 0 {
			return
		}
		if !exists {
			m.Rcode = dns.RcodeNameError
		}
		m.Ns = []dns.RR{zone.negative}
		return
	}
}
