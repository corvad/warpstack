package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	DefaultDirectory = acme.LetsEncryptURL
	maxRetries       = 3
)

func Thumbprint(key crypto.Signer) (string, error) {
	return acme.JWKThumbprint(key.Public())
}

type Issuer struct {
	Client *acme.Client
	Logger *slog.Logger
}

func NewIssuer(key crypto.Signer, directory string, logger *slog.Logger) *Issuer {
	client := &acme.Client{Key: key, DirectoryURL: directory, UserAgent: "warpstack"}
	client.RetryBackoff = func(n int, _ *http.Request, _ *http.Response) time.Duration {
		if n > maxRetries {
			return -1
		}
		return time.Duration(n) * time.Second
	}
	return &Issuer{Client: client, Logger: logger}
}

type Publisher interface {
	Publish(ctx context.Context, domain string, values []string) error
}

func (i *Issuer) IssueWildcard(ctx context.Context, domain string, dns Publisher) (chain, key []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if _, err := i.Client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, fmt.Errorf("ACME account: %w", err)
	}
	names := []string{domain, "*." + domain}
	order, err := i.Client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, nil, fmt.Errorf("ACME order for %s: %w", domain, err)
	}
	type pending struct {
		authz     string
		challenge *acme.Challenge
	}
	var todo []pending
	var values []string
	for _, authzURL := range order.AuthzURLs {
		authz, err := i.Client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, nil, fmt.Errorf("ACME authorization for %s: %w", domain, err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var challenge *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "dns-01" {
				challenge = c
			}
		}
		if challenge == nil {
			return nil, nil, fmt.Errorf("ACME server offers no dns-01 challenge for %s", domain)
		}
		value, err := i.Client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return nil, nil, err
		}
		todo = append(todo, pending{authz: authz.URI, challenge: challenge})
		values = append(values, value)
	}
	if len(todo) > 0 {
		defer func() {
			withdraw, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if err := dns.Publish(withdraw, domain, nil); err != nil {
				i.Logger.Warn("could not withdraw the DNS challenge record, it expires on its own", "domain", domain, "error", err)
			}
		}()
		if err := dns.Publish(ctx, domain, values); err != nil {
			return nil, nil, fmt.Errorf("publish the DNS challenge for %s: %w", domain, err)
		}
		for _, p := range todo {
			if _, err := i.Client.Accept(ctx, p.challenge); err != nil {
				return nil, nil, fmt.Errorf("ACME challenge for %s: %w", domain, err)
			}
		}
		for _, p := range todo {
			if _, err := i.Client.WaitAuthorization(ctx, p.authz); err != nil {
				return nil, nil, fmt.Errorf("ACME validation of %s: %w", domain, err)
			}
		}
	}
	return i.finalize(ctx, order, names)
}

func (i *Issuer) Issue(ctx context.Context, host string) (chain, key []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if _, err := i.Client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, fmt.Errorf("ACME account: %w", err)
	}
	order, err := i.Client.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return nil, nil, fmt.Errorf("ACME order for %s: %w", host, err)
	}
	for _, authzURL := range order.AuthzURLs {
		authz, err := i.Client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, nil, fmt.Errorf("ACME authorization for %s: %w", host, err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var challenge *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "http-01" {
				challenge = c
			}
		}
		if challenge == nil {
			return nil, nil, fmt.Errorf("ACME server offers no http-01 challenge for %s", host)
		}
		if _, err := i.Client.Accept(ctx, challenge); err != nil {
			return nil, nil, fmt.Errorf("ACME challenge for %s: %w", host, err)
		}
		if _, err := i.Client.WaitAuthorization(ctx, authz.URI); err != nil {
			return nil, nil, fmt.Errorf("ACME validation of %s: %w", host, err)
		}
	}
	return i.finalize(ctx, order, []string{host})
}

func (i *Issuer) finalize(ctx context.Context, order *acme.Order, names []string) (chain, key []byte, err error) {
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, certKey)
	if err != nil {
		return nil, nil, err
	}
	der, _, err := i.Client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME certificate for %s: %w", names[0], err)
	}
	for _, block := range der {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return nil, nil, err
	}
	key = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return chain, key, nil
}
