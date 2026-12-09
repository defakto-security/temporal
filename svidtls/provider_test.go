package svidtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/stretchr/testify/require"
	"go.temporal.io/server/common/authorization"
	"go.temporal.io/server/common/log"
	"google.golang.org/grpc/credentials"

	"github.com/defakto-security/temporal/authn"
	"github.com/defakto-security/temporal/config"
)

const td = "example.org"

type fakeSource struct {
	svid   *x509svid.SVID
	bundle *x509bundle.Bundle
}

func (f *fakeSource) GetX509SVID() (*x509svid.SVID, error) { return f.svid, nil }
func (f *fakeSource) GetX509BundleForTrustDomain(spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return f.bundle, nil
}

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T) ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return ca{cert, key}
}

func (c ca) issue(t *testing.T, id string, usage x509.ExtKeyUsage) *x509svid.SVID {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	u, err := url.Parse(id)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), URIs: []*url.URL{u},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, key.Public(), c.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &x509svid.SVID{ID: spiffeid.RequireFromString(id), Certificates: []*x509.Certificate{cert}, PrivateKey: key}
}

// handshake dials a server using cfg. clientCert may be nil. It returns the
// client-side handshake error and the server-side one.
func handshake(t *testing.T, cfg *tls.Config, trust *x509.CertPool, clientCert *tls.Certificate) (clientErr, serverErr error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = c.Close() }()
		done <- c.(*tls.Conn).Handshake()
	}()
	cc := &tls.Config{RootCAs: trust, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // SAN is a URI, not a host name
	if clientCert != nil {
		cc.Certificates = []tls.Certificate{*clientCert}
	}
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	tc := tls.Client(conn, cc)
	clientErr = tc.Handshake()
	if clientErr == nil {
		// TLS 1.3 reports a rejected client cert on the first read.
		_ = tc.SetReadDeadline(time.Now().Add(time.Second))
		_, clientErr = tc.Read(make([]byte, 1))
		if errors.Is(clientErr, io.EOF) {
			clientErr = nil // the server closed cleanly after its handshake
		}
	}
	return clientErr, <-done
}

func providerFor(t *testing.T, requireClient bool) (*Provider, ca) {
	t.Helper()
	root := newCA(t)
	src := &fakeSource{
		svid:   root.issue(t, "spiffe://"+td+"/ns/temporal/sa/frontend", x509.ExtKeyUsageServerAuth),
		bundle: x509bundle.FromX509Authorities(spiffeid.RequireTrustDomainFromString(td), []*x509.Certificate{root.cert}),
	}
	return newProvider(nil, src, requireClient), root
}

func clientCertFrom(s *x509svid.SVID) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{s.Certificates[0].Raw}, PrivateKey: s.PrivateKey}
}

func TestFrontendServerConfig(t *testing.T) {
	t.Parallel()
	t.Run("no client cert is accepted when not required", func(t *testing.T) {
		t.Parallel()
		p, _ := providerFor(t, false)
		cfg, err := p.GetFrontendServerConfig()
		require.NoError(t, err)
		cErr, sErr := handshake(t, cfg, nil, nil)
		require.NoError(t, cErr)
		require.NoError(t, sErr)
	})
	t.Run("a client cert from the trust domain is accepted", func(t *testing.T) {
		t.Parallel()
		p, root := providerFor(t, true)
		cfg, err := p.GetFrontendServerConfig()
		require.NoError(t, err)
		cl := root.issue(t, "spiffe://"+td+"/ns/temporal/sa/worker", x509.ExtKeyUsageClientAuth)
		cErr, sErr := handshake(t, cfg, nil, clientCertFrom(cl))
		require.NoError(t, cErr)
		require.NoError(t, sErr)
	})
	t.Run("a client cert from an unknown root is refused", func(t *testing.T) {
		t.Parallel()
		p, _ := providerFor(t, false)
		cfg, err := p.GetFrontendServerConfig()
		require.NoError(t, err)
		other := newCA(t)
		cl := other.issue(t, "spiffe://"+td+"/ns/temporal/sa/worker", x509.ExtKeyUsageClientAuth)
		cErr, sErr := handshake(t, cfg, nil, clientCertFrom(cl))
		require.Error(t, sErr)
		require.Error(t, cErr)
	})
	t.Run("a missing client cert is refused when required", func(t *testing.T) {
		t.Parallel()
		p, _ := providerFor(t, true)
		cfg, err := p.GetFrontendServerConfig()
		require.NoError(t, err)
		cErr, sErr := handshake(t, cfg, nil, nil)
		require.Error(t, sErr)
		require.Error(t, cErr)
	})
}

// A worker cert accepted by the provider reaches the claim mapper as a service
// identity, though the handshake leaves VerifiedChains empty.
func TestHandshakeToClaims(t *testing.T) {
	t.Parallel()
	p, root := providerFor(t, false)
	cfg, err := p.GetFrontendServerConfig()
	require.NoError(t, err)
	id := "spiffe://" + td + "/ns/temporal/sa/worker"
	cl := root.issue(t, id, x509.ExtKeyUsageClientAuth)

	c1, c2 := net.Pipe()
	srv := tls.Server(c1, cfg)
	cli := tls.Client(c2, &tls.Config{
		Certificates: []tls.Certificate{*clientCertFrom(cl)}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, //nolint:gosec // SAN is a URI
	})
	errc := make(chan error, 1)
	go func() { errc <- cli.Handshake() }()
	require.NoError(t, srv.Handshake())
	require.NoError(t, <-errc)
	state := srv.ConnectionState()
	require.Empty(t, state.VerifiedChains)

	m, err := authn.NewClaimMapper(&config.Config{ClientCertAuth: true}, authn.DenyAllVerifier(), log.NewNoopLogger(),
		authn.WithX509Bundles(p.source), authn.WithTLSVerifiedCerts())
	require.NoError(t, err)
	got, err := m.GetClaims(&authorization.AuthInfo{TLSConnection: &credentials.TLSInfo{State: state}})
	require.NoError(t, err)
	require.Equal(t, authn.RoleClassService, got.Extensions)
	require.Equal(t, id, got.Subject)
}
