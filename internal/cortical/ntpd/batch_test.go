package ntpd

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/corvad/warpstack/internal/cortical/ratelimit"
)

func clientPacket() []byte {
	b := make([]byte, packetSize)
	b[0] = 4<<3 | modeClient
	binary.BigEndian.PutUint64(b[40:], 0x0123456789abcdef)
	return b
}

func ntpTime(b []byte) time.Time {
	sec := binary.BigEndian.Uint32(b)
	frac := binary.BigEndian.Uint32(b[4:])
	return time.Unix(int64(sec)-2208988800, int64(frac)*1e9>>32)
}

func TestServeBurst(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(quiet(), syncedStatus)
	srv.limiter = ratelimit.New(time.Nanosecond, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, conn) }()
	defer func() {
		cancel()
		<-done
	}()
	addr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	const clients, each = 16, 30
	var wg sync.WaitGroup
	errs := make(chan string, clients)
	for range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
			if err != nil {
				errs <- err.Error()
				return
			}
			defer c.Close()
			req := clientPacket()
			before := time.Now()
			for range each {
				c.Write(req)
			}
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			reply := make([]byte, 128)
			for got := 0; got < each; got++ {
				n, err := c.Read(reply)
				if err != nil {
					errs <- "missing replies: " + err.Error()
					return
				}
				if n != packetSize || reply[0]&7 != modeServer || binary.BigEndian.Uint64(reply[24:]) != 0x0123456789abcdef {
					errs <- "malformed reply"
					return
				}
				rx, tx := ntpTime(reply[32:]), ntpTime(reply[40:])
				if tx.Before(rx) || rx.Before(before.Add(-time.Millisecond)) || tx.Sub(rx) > time.Second {
					errs <- "bad timestamps " + rx.String() + " " + tx.String()
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.replies.Load() < clients*each && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := srv.replies.Load(); got != clients*each {
		t.Errorf("replies = %d, want %d", got, clients*each)
	}
}

func TestServeIPv6(t *testing.T) {
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	srv := NewServer(quiet(), syncedStatus)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, conn) }()
	defer func() {
		cancel()
		<-done
	}()
	addr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, err := Query(context.Background(), netip.AddrPortFrom(addr.Addr(), addr.Port()), 2*time.Second); err != nil {
		t.Fatal(err)
	}
}

func benchServe(b *testing.B, simple bool) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	srv := NewServer(quiet(), syncedStatus)
	srv.limiter = ratelimit.New(time.Nanosecond, 1<<30)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		if simple {
			srv.serveSimple(ctx, conn)
		} else {
			srv.Serve(ctx, conn)
		}
	}()
	addr := conn.LocalAddr().(*net.UDPAddr)
	const clients = 8
	var wg sync.WaitGroup
	per := b.N/clients + 1
	b.ResetTimer()
	for range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := net.DialUDP("udp", nil, addr)
			defer c.Close()
			req := clientPacket()
			reply := make([]byte, 128)
			for i := 0; i < per; i++ {
				c.Write(req)
				if i%32 == 31 {
					c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
					for range 32 {
						if _, err := c.Read(reply); err != nil {
							break
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	b.StopTimer()
	b.ReportMetric(float64(srv.replies.Load())/b.Elapsed().Seconds(), "replies/s")
	cancel()
	<-done
}

func BenchmarkServeSimple(b *testing.B) { benchServe(b, true) }
func BenchmarkServeBatch(b *testing.B)  { benchServe(b, false) }
