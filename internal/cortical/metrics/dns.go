package metrics

import "sync/atomic"

var rcodes = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "other"}

type dnsCounters struct {
	udp     []*Counter
	tcp     []*Counter
	limited *Counter
}

var dnsState atomic.Pointer[dnsCounters]

func EnableDNS(r *Registry) {
	vec := r.Counter("warpstack_dns_responses_total", "DNS responses sent, by transport and response code.", "proto", "rcode")
	c := &dnsCounters{}
	for _, name := range rcodes {
		c.udp = append(c.udp, vec.With("udp", name))
		c.tcp = append(c.tcp, vec.With("tcp", name))
	}
	c.limited = r.Counter("warpstack_dns_rate_limited_total", "UDP DNS queries dropped or answered truncated by the per-prefix rate limit.").With()
	dnsState.Store(c)
}

func DNSResponse(network string, rcode int) {
	c := dnsState.Load()
	if c == nil {
		return
	}
	if rcode < 0 || rcode >= len(rcodes)-1 {
		rcode = len(rcodes) - 1
	}
	if network == "udp" {
		c.udp[rcode].Inc()
		return
	}
	c.tcp[rcode].Inc()
}

func DNSLimited() {
	if c := dnsState.Load(); c != nil {
		c.limited.Inc()
	}
}
