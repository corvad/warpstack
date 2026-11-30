package ntpd

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func syncedStatus(now time.Time) Status {
	return Status{
		Synced:         true,
		Stratum:        2,
		RefID:          0xC0000201,
		RefTime:        now.Add(-30 * time.Second),
		RootDelay:      12 * time.Millisecond,
		RootDispersion: 3 * time.Millisecond,
	}
}

func TestParseTracking(t *testing.T) {
	now := time.Unix(1796054400, 0)
	const normal = "D8EF2300,216.239.35.0,2,1796054380.811988048,-0.000167473,0.000016528,0.000101980,-23.459,0.001,0.054,0.022392185,0.001004644,64.5,Normal\n"
	st, err := parseTracking(normal, now)
	if err != nil {
		t.Fatalf("parseTracking: %v", err)
	}
	if !st.Synced || st.Stratum != 2 || st.RefID != 0xD8EF2300 || st.Leap != 0 {
		t.Errorf("status = %+v", st)
	}
	if d := st.RootDelay - 22392185*time.Nanosecond; d < -time.Microsecond || d > time.Microsecond {
		t.Errorf("root delay = %v", st.RootDelay)
	}
	if d := st.RootDispersion - 1004644*time.Nanosecond; d < -time.Microsecond || d > time.Microsecond {
		t.Errorf("root dispersion = %v", st.RootDispersion)
	}
	if age := now.Sub(st.RefTime); age < 19*time.Second || age > 20*time.Second {
		t.Errorf("reference age = %v", age)
	}

	unsynced := []struct {
		name string
		line string
	}{
		{"not synchronised", "00000000,,0,0.000000000,0.000000000,0.000000000,0.000000000,0.000,0.000,0.000,1.000000000,1.000000000,0.0,Not synchronised"},
		{"stale reference", strings.Replace(normal, "1796054380", "1796000000", 1)},
		{"large root distance", strings.Replace(normal, "0.001004644", "2.500000000", 1)},
		{"stratum 16", strings.Replace(normal, ",2,", ",16,", 1)},
		{"unknown leap", strings.Replace(normal, "Normal", "Maybe", 1)},
	}
	for _, tt := range unsynced {
		t.Run(tt.name, func(t *testing.T) {
			st, err := parseTracking(tt.line, now)
			if err != nil {
				t.Fatalf("parseTracking: %v", err)
			}
			if st.Synced {
				t.Errorf("status = %+v, want not synchronized", st)
			}
		})
	}
	if st, err := parseTracking(strings.Replace(normal, "Normal", "Insert second", 1), now); err != nil || !st.Synced || st.Leap != 1 {
		t.Errorf("insert second: status = %+v, err = %v", st, err)
	}
	for _, bad := range []string{"", "506 Cannot talk to daemon", strings.Replace(normal, "D8EF2300", "nothex", 1), strings.Replace(normal, "0.022392185", "x", 1)} {
		if _, err := parseTracking(bad, now); err == nil {
			t.Errorf("parseTracking(%q) succeeded, want error", bad)
		}
	}
}

func TestTrackerGoesStale(t *testing.T) {
	now := time.Now()
	tr := NewTracker(nil, quiet())
	if tr.Status(now).Synced {
		t.Error("a tracker with no sample reports synchronized")
	}
	tr.last.Store(&sample{status: syncedStatus(now), at: now})
	if !tr.Status(now.Add(staleAfter / 2)).Synced {
		t.Error("a fresh sample is not used")
	}
	if tr.Status(now.Add(staleAfter + time.Second)).Synced {
		t.Error("a stale sample still reports synchronized")
	}
}

func TestTrackerPoll(t *testing.T) {
	var fail atomic.Bool
	tr := NewTracker(func(context.Context) (string, error) {
		if fail.Load() {
			return "", errors.New("chronyd is down")
		}
		ref := strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)
		return "C0000201,192.0.2.1,3," + ref + ".500000000,0,0,0,0,0,0,0.010,0.002,64.0,Normal", nil
	}, quiet())
	if err := tr.poll(context.Background()); err != nil {
		t.Fatalf("poll: %v", err)
	}
	if st := tr.Status(time.Now()); !st.Synced || st.Stratum != 3 {
		t.Errorf("status = %+v", st)
	}
	fail.Store(true)
	if err := tr.poll(context.Background()); err == nil {
		t.Error("poll succeeded with a failing fetch")
	}
}

func TestTimestampRoundTrip(t *testing.T) {
	for _, want := range []time.Time{
		time.Unix(1796054400, 123456789),
		time.Unix(2085978496, 5),
		time.Unix(2085978495, 999999999),
		time.Unix(4000000000, 500000000),
	} {
		b := make([]byte, 8)
		putTimestamp(b, want)
		got := timestamp(b)
		if d := got.Sub(want); d < -time.Nanosecond || d > time.Nanosecond {
			t.Errorf("round trip of %v gave %v", want, got)
		}
	}
	b := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	putTimestamp(b, time.Time{})
	if binary.BigEndian.Uint64(b) != 0 {
		t.Error("zero time is not encoded as zero")
	}
	b = make([]byte, 4)
	putShort(b, 1500*time.Millisecond)
	if got := binary.BigEndian.Uint32(b); got != 0x00018000 {
		t.Errorf("short 1.5 s = %#x", got)
	}
	if got := short(b); got != 1500*time.Millisecond {
		t.Errorf("short round trip = %v", got)
	}
}

func TestParseRequest(t *testing.T) {
	packet := func(first byte, n int) []byte {
		b := make([]byte, n)
		b[0] = first
		return b
	}
	tests := []struct {
		name string
		in   []byte
		ok   bool
	}{
		{"v4 client", packet(4<<3|3, 48), true},
		{"v3 client", packet(3<<3|3, 48), true},
		{"v1 without a mode", packet(1<<3, 48), true},
		{"client with extensions", packet(4<<3|3, 68), true},
		{"short", packet(4<<3|3, 47), false},
		{"server mode", packet(4<<3|4, 48), false},
		{"symmetric", packet(4<<3|1, 48), false},
		{"control", packet(2<<3|6, 48), false},
		{"private", packet(2<<3|7, 48), false},
		{"version 0", packet(3, 48), false},
		{"version 5", packet(5<<3|3, 48), false},
	}
	for _, tt := range tests {
		if _, ok := parseRequest(tt.in); ok != tt.ok {
			t.Errorf("%s: accepted = %v, want %v", tt.name, ok, tt.ok)
		}
	}
}

func TestBuildReply(t *testing.T) {
	now := time.Unix(1796054400, 250000000)
	req := request{version: 3, poll: 6, transmit: [8]byte{9, 8, 7, 6, 5, 4, 3, 2}}
	b := make([]byte, packetSize)
	buildReply(b, req, syncedStatus(now), now, now.Add(40*time.Microsecond))
	if b[0] != 0<<6|3<<3|4 {
		t.Errorf("first byte = %#x", b[0])
	}
	if b[1] != 2 || b[2] != 6 || int8(b[3]) != precision {
		t.Errorf("stratum, poll, precision = %d, %d, %d", b[1], b[2], int8(b[3]))
	}
	if got := binary.BigEndian.Uint32(b[12:]); got != 0xC0000201 {
		t.Errorf("reference id = %#x", got)
	}
	if string(b[24:32]) != string(req.transmit[:]) {
		t.Error("origin timestamp does not echo the request")
	}
	if got := timestamp(b[40:]).Sub(timestamp(b[32:])); got < 39*time.Microsecond || got > 41*time.Microsecond {
		t.Errorf("transmit - receive = %v", got)
	}
	buildReply(b, req, Status{Stratum: 2, RefID: 1, RootDelay: time.Second}, now, now)
	if b[0]>>6 != leapUnsynchronized || b[1] != 0 {
		t.Errorf("unsynchronized reply has leap %d stratum %d", b[0]>>6, b[1])
	}
	if binary.BigEndian.Uint32(b[4:]) != 0 || binary.BigEndian.Uint32(b[12:]) != 0 || binary.BigEndian.Uint64(b[16:]) != 0 {
		t.Error("unsynchronized reply carries reference data")
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(250*time.Millisecond, 4)
	a := netip.MustParseAddr("192.0.2.1")
	now := time.Unix(1796054400, 0)
	for i := range 4 {
		if !l.allow(a, now) {
			t.Fatalf("packet %d of the burst was dropped", i+1)
		}
	}
	if l.allow(a, now) {
		t.Error("packet beyond the burst was allowed")
	}
	if !l.allow(netip.MustParseAddr("192.0.2.2"), now) {
		t.Error("another client was limited")
	}
	if !l.allow(netip.MustParseAddr("::ffff:192.0.2.3"), now) {
		t.Error("a mapped address was limited")
	}
	if l.allow(a, now.Add(100*time.Millisecond)) {
		t.Error("allowed before a token was earned")
	}
	if !l.allow(a, now.Add(300*time.Millisecond)) {
		t.Error("dropped after a token was earned")
	}
	if !l.allow(a, now.Add(time.Hour)) {
		t.Error("dropped after a long pause")
	}
	v6 := netip.MustParseAddr("2001:db8:0:1200::1")
	for range 4 {
		l.allow(v6, now)
	}
	if l.allow(netip.MustParseAddr("2001:db8:0:12ff::2"), now) {
		t.Error("a second address in the same /56 was not limited")
	}
	if !l.allow(netip.MustParseAddr("2001:db8:0:1300::1"), now) {
		t.Error("a neighbouring /56 was limited")
	}
}

func startServer(t *testing.T, status func(time.Time) Status) (*Server, netip.AddrPort) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(quiet(), status)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, conn) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return srv, conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestServe(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, addr := startServer(t, func(now time.Time) Status {
		if !synced.Load() {
			return Status{}
		}
		return syncedStatus(now)
	})
	ctx := context.Background()

	r, err := Query(ctx, addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if r.Stratum != 2 || r.RefID != 0xC0000201 {
		t.Errorf("reply = %+v", r)
	}
	if r.Offset < -50*time.Millisecond || r.Offset > 50*time.Millisecond {
		t.Errorf("offset = %v against our own clock", r.Offset)
	}
	if r.Delay < 0 || r.Delay > time.Second {
		t.Errorf("delay = %v", r.Delay)
	}
	if d := r.RootDelay - 12*time.Millisecond; d < -time.Millisecond || d > time.Millisecond {
		t.Errorf("root delay = %v", r.RootDelay)
	}

	synced.Store(false)
	if _, err := Query(ctx, addr, 2*time.Second); err == nil || !strings.Contains(err.Error(), "not synchronized") {
		t.Errorf("query of an unsynchronized server: err = %v", err)
	}
	synced.Store(true)

	c, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ignored := [][]byte{
		make([]byte, 12),
		append([]byte{4<<3 | 4}, make([]byte, 47)...),
		append([]byte{2<<3 | 6}, make([]byte, 47)...),
		append([]byte{2<<3 | 7}, make([]byte, 199)...),
	}
	for _, p := range ignored {
		if _, err := c.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := c.Read(make([]byte, 512)); err == nil {
		t.Errorf("got a %d-byte answer to a packet that must be ignored", n)
	}
	if got := srv.invalid.Load(); got != uint64(len(ignored)) {
		t.Errorf("invalid count = %d, want %d", got, len(ignored))
	}

	big := append([]byte{4<<3 | 3}, make([]byte, 467)...)
	if _, err := c.Write(big); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(make([]byte, 512))
	if err != nil {
		t.Fatalf("no answer to a client packet with extensions: %v", err)
	}
	if n != packetSize {
		t.Errorf("answer to a %d-byte request is %d bytes, want %d", len(big), n, packetSize)
	}
}

func TestServeLimitsFloods(t *testing.T) {
	srv, addr := startServer(t, syncedStatus)
	c, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := append([]byte{4<<3 | 3}, make([]byte, 47)...)
	const sent = 4 * limitBurst
	for range sent {
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.requests.Load() < sent && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.replies.Load(); got < limitBurst || got > limitBurst+8 {
		t.Errorf("answered %d of %d flooded requests, want about %d", got, sent, limitBurst)
	}
	if srv.limited.Load() == 0 {
		t.Error("nothing was rate limited")
	}
}
