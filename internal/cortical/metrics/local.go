package metrics

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"
)

const (
	PortDNS  = 7411
	PortHTTP = 7412
	PortNTP  = 7413
	PortSTUN = 7414

	maxBody = 4 << 20
)

type Daemon struct {
	Name string
	Port int
}

var Daemons = []Daemon{{"dnsd", PortDNS}, {"httpd", PortHTTP}, {"ntpd", PortNTP}, {"stund", PortSTUN}}

func local(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func ServeLocal(ctx context.Context, logger *slog.Logger, r *Registry, port int) {
	ln, err := net.Listen("tcp", local(port))
	if err != nil {
		logger.Warn("metrics are not exported from this daemon", "error", err)
		return
	}
	srv := &http.Server{Handler: r.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	srv.Serve(ln)
}

var client = &http.Client{Timeout: 2 * time.Second}

func FetchLocal(ctx context.Context, port int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+local(port)+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("local metrics on port %d answered %s", port, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}
