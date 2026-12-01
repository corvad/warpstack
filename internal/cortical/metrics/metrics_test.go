package metrics

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWrite(t *testing.T) {
	r := New()
	requests := r.Counter("test_requests_total", "Requests served.", "host", "code")
	requests.With("example.com", "200").Add(41)
	requests.With("example.com", "200").Inc()
	requests.With("a\"b\\c\nd", "404").Inc()
	r.Counter("test_plain_total", "No labels.").With().Add(7)
	r.Counter("test_unused_total", "Never touched.", "x")
	r.Collect(KindGauge, "test_temperature", "A gauge\nwith a newline.", []string{"zone"}, func() []Sample {
		return []Sample{{[]string{"b"}, 1.5}, {[]string{"a"}, math.Inf(1)}, {nil, math.NaN()}}
	})
	var buf bytes.Buffer
	if err := r.Write(&buf); err != nil {
		t.Fatal(err)
	}
	want := `# HELP test_plain_total No labels.
# TYPE test_plain_total counter
test_plain_total 7
# HELP test_requests_total Requests served.
# TYPE test_requests_total counter
test_requests_total{host="a\"b\\c\nd",code="404"} 1
test_requests_total{host="example.com",code="200"} 42
# HELP test_temperature A gauge\nwith a newline.
# TYPE test_temperature gauge
test_temperature{zone=""} NaN
test_temperature{zone="a"} +Inf
test_temperature{zone="b"} 1.5
`
	if buf.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", buf.String(), want)
	}
}

func TestCountersAreShared(t *testing.T) {
	r := New()
	a := r.Counter("test_total", "x", "k").With("v")
	b := r.Counter("test_total", "x", "k").With("v")
	if a != b {
		t.Fatal("the same series resolved to two counters")
	}
	if got := r.Counter("test_total", "x", "k").With("v", "extra"); got != a {
		t.Error("surplus label values must be ignored")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				r.Counter("test_total", "x", "k").With("v").Inc()
			}
		}()
	}
	wg.Wait()
	if a.Value() != 8000 {
		t.Errorf("counter = %d, want 8000", a.Value())
	}
}

func TestDNS(t *testing.T) {
	DNSResponse("udp", 0)
	r := New()
	EnableDNS(r)
	DNSResponse("udp", 0)
	DNSResponse("udp", 0)
	DNSResponse("tcp", 3)
	DNSResponse("udp", 5)
	DNSResponse("udp", 23)
	DNSResponse("tcp", -1)
	var buf bytes.Buffer
	r.Write(&buf)
	for _, want := range []string{
		`warpstack_dns_responses_total{proto="udp",rcode="NOERROR"} 2`,
		`warpstack_dns_responses_total{proto="tcp",rcode="NXDOMAIN"} 1`,
		`warpstack_dns_responses_total{proto="udp",rcode="REFUSED"} 1`,
		`warpstack_dns_responses_total{proto="udp",rcode="other"} 1`,
		`warpstack_dns_responses_total{proto="tcp",rcode="other"} 1`,
		`warpstack_dns_responses_total{proto="tcp",rcode="SERVFAIL"} 0`,
	} {
		if !strings.Contains(buf.String(), want+"\n") {
			t.Errorf("missing %q in:\n%s", want, buf.String())
		}
	}
	dnsState.Store(nil)
}

func TestServeAndFetchLocal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	r := New()
	r.Counter("test_total", "x").With().Add(3)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		ServeLocal(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), r, port)
		close(done)
	}()
	var body []byte
	for i := 0; i < 100; i++ {
		if body, err = FetchLocal(context.Background(), port); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || !strings.Contains(string(body), "test_total 3\n") {
		t.Fatalf("fetch: %v, body %q", err, body)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the local listener did not stop")
	}
	if _, err := FetchLocal(context.Background(), port); err == nil {
		t.Error("a stopped daemon still answered")
	}
}
