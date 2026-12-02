package listen

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestUDPServesUntilCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	served := make(chan netip.AddrPort, 1)
	done := make(chan struct{})
	go func() {
		UDP(ctx, logger, netip.MustParseAddrPort("127.0.0.1:0"), func(ctx context.Context, c *net.UDPConn) error {
			served <- c.LocalAddr().(*net.UDPAddr).AddrPort()
			<-ctx.Done()
			return nil
		})
		close(done)
	}()
	select {
	case a := <-served:
		if !a.Addr().IsLoopback() || a.Port() == 0 {
			t.Fatalf("bound %v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve was never called")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(retry + time.Second):
		t.Fatal("UDP did not return after cancel")
	}
}

func TestTCPRetriesWhileAddressIsTaken(t *testing.T) {
	held, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := held.Addr().(*net.TCPAddr).AddrPort()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	served := make(chan struct{}, 1)
	go TCP(ctx, logger, addr, func(ctx context.Context, ln *net.TCPListener) error {
		served <- struct{}{}
		<-ctx.Done()
		return nil
	})
	select {
	case <-served:
		t.Fatal("served on an address that was in use")
	case <-time.After(200 * time.Millisecond):
	}
	held.Close()
	select {
	case <-served:
	case <-time.After(retry + 2*time.Second):
		t.Fatal("did not bind after the address was freed")
	}
}
