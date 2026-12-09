// Package svidtls serves the Temporal frontend over TLS with a certificate
// read from the SPIFFE Workload API, in this process. No sidecar writes cert
// files and Temporal never reloads them from disk: the agent streams each
// renewed X.509-SVID and the next handshake uses it.
package svidtls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"go.temporal.io/server/common/rpc/encryption"

	"github.com/defakto-security/temporal/config"
)

// Provider is Temporal's stock TLS provider with one change: the frontend
// server config takes its certificate and client roots from the Workload API.
// Every other config (internode, clients, remote clusters) is the stock one.
type Provider struct {
	encryption.TLSConfigProvider

	source        x509Source
	requireClient bool
}

// x509Source is the part of workloadapi.X509Source this package needs.
type x509Source interface {
	x509svid.Source
	x509bundle.Source
}

// New opens an X.509 source on the Workload API and waits up to timeout for
// the first SVID, so the server never starts unable to present a cert.
// stock supplies every config but the frontend server one. requireClient
// mirrors Temporal's tls.frontend.server.requireClientAuth. The returned func
// closes the source.
func New(
	ctx context.Context,
	cfg config.WorkloadAPIConfig,
	stock encryption.TLSConfigProvider,
	requireClient bool,
	timeout time.Duration,
) (*Provider, func() error, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var opts []workloadapi.X509SourceOption
	if cfg.Address != "" {
		opts = append(opts, workloadapi.WithClientOptions(workloadapi.WithAddr(cfg.Address)))
	}
	src, err := workloadapi.NewX509Source(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("frontend TLS from workload API: %w", err)
	}
	return newProvider(stock, src, requireClient), src.Close, nil
}

func newProvider(stock encryption.TLSConfigProvider, src x509Source, requireClient bool) *Provider {
	return &Provider{TLSConfigProvider: stock, source: src, requireClient: requireClient}
}

// GetFrontendServerConfig returns the frontend's TLS config.
//
// The server presents the pod's own SVID, fetched on each handshake. A client
// cert is checked against the X.509 roots of the trust domain in its own URI
// SAN. The checked chain is not left in VerifiedChains, so the claim mapper
// must be built with authn.WithTLSVerifiedCerts. With requireClient a missing cert fails
// the handshake. Without it, a caller with no cert may connect, so JWT-SVID
// clients can use this port while the worker and scheduler use mTLS.
func (p *Provider) GetFrontendServerConfig() (*tls.Config, error) {
	cfg := tlsconfig.TLSServerConfig(p.source)
	cfg.MinVersion = tls.VersionTLS12
	cfg.ClientAuth = tls.RequestClientCert
	if p.requireClient {
		cfg.ClientAuth = tls.RequireAnyClientCert
	}
	// VerifyConnection runs on resumed sessions too, so a cert is checked
	// against the current roots every time, not only at the first handshake.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			if p.requireClient {
				return errors.New("client certificate required")
			}
			return nil
		}
		_, _, err := x509svid.Verify(cs.PeerCertificates, p.source)
		return err
	}
	return cfg, nil
}
