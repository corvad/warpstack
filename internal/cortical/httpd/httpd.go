package httpd

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

type Config struct {
	HTTPAddr  string
	HTTPSAddr string
	WebDir    string
	TLSDir    string
	NodeName  string

	ACMEThumbprint string
	Version        func() string
	Backends       map[string][]string
	SiteDeploy     http.Handler
}

func newServer(handler http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
	}
}

func Serve(ctx context.Context, logger *slog.Logger, h *Handler, httpLn, httpsLn net.Listener) error {
	plain := newServer(h.HTTP(), logger)
	secure := newServer(h.HTTPS(), logger)
	secure.TLSConfig = h.TLSConfig()
	errc := make(chan error, 2)
	go func() { errc <- plain.Serve(httpLn) }()
	go func() { errc <- secure.ServeTLS(httpsLn, "", "") }()

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	for {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			plain.Shutdown(shutdown)
			secure.Shutdown(shutdown)
			return nil
		case err := <-errc:
			plain.Close()
			secure.Close()
			return fmt.Errorf("http server stopped: %w", err)
		case <-hup:
			if err := h.Reload(); err != nil {
				logger.Error("reload failed, keeping previous sites", "error", err)
			}
		}
	}
}

func Run(ctx context.Context, logger *slog.Logger, cfg Config) error {
	h, err := NewHandler(cfg, logger)
	if err != nil {
		return fmt.Errorf("load sites: %w", err)
	}
	httpLn, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return err
	}
	httpsLn, err := net.Listen("tcp", cfg.HTTPSAddr)
	if err != nil {
		httpLn.Close()
		return err
	}
	return Serve(ctx, logger, h, httpLn, httpsLn)
}
