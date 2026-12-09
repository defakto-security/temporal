// Command server is the defakto-spiffe-temporal custom Temporal server build.
//
// It is the stock go.temporal.io/server wired with two hooks:
//   - authn.ClaimMapper   maps a Defakto SPIFFE identity to Temporal Claims.
//   - authz.CedarAuthorizer decides f(principal, namespace, action).
//
// Everything else — persistence, the frontend, matching, history — is the
// upstream server unchanged. This package compiles those hooks into a single
// binary published as the defakto-spiffe-temporal image. A customer runs it
// on the stock Temporal Helm chart by swapping image: and mounting a ConfigMap
// that carries the Workload API, audience and attribute config and the Cedar policy.
package main

import (
	"context"
	"errors"
	"fmt"
	stdlog "log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	// Persistence plugins the stock server loads; a custom main must import
	// them itself or the server cannot open its datastore.
	_ "go.temporal.io/server/common/persistence/sql/sqlplugin/mysql"
	_ "go.temporal.io/server/common/persistence/sql/sqlplugin/postgresql"
	_ "go.temporal.io/server/common/persistence/sql/sqlplugin/sqlite"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"go.temporal.io/server/common/authorization"
	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/log"
	"go.temporal.io/server/common/log/tag"
	"go.temporal.io/server/common/metrics"
	"go.temporal.io/server/common/rpc/encryption"
	"go.temporal.io/server/temporal"

	"github.com/defakto-security/temporal/authn"
	"github.com/defakto-security/temporal/authz"
	spiffeconfig "github.com/defakto-security/temporal/config"
	"github.com/defakto-security/temporal/dbauth"
	"github.com/defakto-security/temporal/svidtls"
)

// EnvServices names the env var selecting which Temporal services this process
// runs, as a comma-separated list (e.g. "frontend,history,matching,worker").
// It mirrors the stock server's TEMPORAL_SERVICES input; unset means run the
// default set. The stock Helm chart sets this per role, so a custom main MUST
// honor it or every pod runs every service.
const EnvServices = "TEMPORAL_SERVICES"

// main runs the server and exits non-zero on error.
func main() {
	if ran, err := runTool(os.Args); ran {
		if err != nil {
			stdlog.Printf("defakto-spiffe-temporal: %s: %v", CmdElasticsearchTool, err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		stdlog.Fatalf("defakto-spiffe-temporal: %v", err)
	}
}

// run starts the Temporal server with the Cedar authorizer.
func run() error {
	// Load Temporal's own config once, as the stock server does, and use that
	// one result for the logger, metrics handler, RDS IAM and the server.
	// Like the stock entrypoint, a host name that does not resolve is not
	// fatal: BIND_ON_IP stays unset and a config that needs it fails on its own.
	if err := setBindEnvFromHost(); err != nil {
		stdlog.Printf("defakto-spiffe-temporal: warning: %v", err)
	}
	tcfg, err := loadTemporalConfig(os.LookupEnv)
	if err != nil {
		return fmt.Errorf("loading temporal config: %w", err)
	}
	logger := log.NewZapLogger(log.BuildZapLogger(tcfg.Log))

	// Our own config contract (trust domain, issuer/aud/JWKS, DevID template,
	// policy path), read from the path the customer's ConfigMap mounts.
	appCfg, err := spiffeconfig.Load(os.Getenv(spiffeconfig.EnvConfigPath))
	if err != nil {
		return err
	}

	services := servicesToStart()
	if appCfg.FrontendTLS.FromWorkloadAPI && slices.Contains(services, "internal-frontend") {
		// svidtls replaces the frontend server config only. internal-frontend
		// reads global.tls.internode, so it would start without this cert.
		return errors.New("frontendTLS.fromWorkloadAPI covers the frontend only: " +
			"run internal-frontend in its own process without it and set global.tls.internode")
	}

	// The claim mapper and the authorizer run only in the services that take
	// client calls. A history, matching or worker pod needs no SPIFFE agent,
	// policy file or watcher, as in the stock image. The config file is still
	// read above, because databaseIAM lives in it.
	//
	// The server builds its metrics handler from the Temporal config AFTER the
	// authorizer is constructed, so the authorizer cannot borrow it. Build it
	// here, the same way the server would, and hand the one instance to
	// everything: decision counters then appear on the server's own metrics
	// endpoint.
	metricsHandler, err := metrics.MetricsHandlerFromConfig(logger, tcfg.Global.Metrics)
	if err != nil {
		return err
	}

	var serverOpts []temporal.ServerOption
	if !appCfg.Authorization() {
		// As the stock image does: Temporal's own global.authorization picks
		// the authorizer, claim mapper and audience mapper. Unset means no
		// authorization at all.
		stockOpts, err := stockAuthorizationOptions(tcfg, logger)
		if err != nil {
			return err
		}
		serverOpts = append(serverOpts, stockOpts...)
		if takesClientCalls(services) {
			logger.Warn("authorizationEnabled=false: the SPIFFE claim mapper and Cedar authorizer are off; " +
				"Temporal's global.authorization settings apply, as in the stock image")
		}
	}
	if appCfg.Authorization() && takesClientCalls(services) {
		// JWT-SVID verification keys stream from the local SPIFFE agent. Wait
		// for the first bundles so the server never starts unable to verify
		// anyone. A SIGTERM during the wait ends it.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		verifier, closeVerifier, err := authn.WorkloadAPIVerifier(ctx, appCfg.WorkloadAPI, 30*time.Second)
		stop()
		if err != nil {
			return err
		}
		defer func() { _ = closeVerifier() }()
		var mapperOpts []authn.Option
		if appCfg.ClientCertAuth {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			b, closeBundles, err := authn.WorkloadAPIX509Bundles(ctx, appCfg.WorkloadAPI, 30*time.Second)
			stop()
			if err != nil {
				return err
			}
			defer func() { _ = closeBundles() }()
			mapperOpts = append(mapperOpts, authn.WithX509Bundles(b))
			if appCfg.FrontendTLS.FromWorkloadAPI {
				mapperOpts = append(mapperOpts, authn.WithTLSVerifiedCerts())
			}
		}
		claimMapper, err := authn.NewClaimMapper(appCfg, verifier, logger, mapperOpts...)
		if err != nil {
			return err
		}

		// The Cedar authorizer loads and checks the customer-owned policy. The
		// server does not start on an absent, unparseable or rejected policy.
		authorizer, err := authz.NewCedarAuthorizer(appCfg, logger)
		if err != nil {
			return err
		}
		authorizer.WithMetrics(metricsHandler, clientServiceName(services))
		defer func() { _ = authorizer.Close() }()
		serverOpts = append(serverOpts,
			temporal.WithAuthorizer(authorizer),
			temporal.WithClaimMapper(func(*config.Config) authorization.ClaimMapper { return claimMapper }),
		)
	}

	// Optional frontend TLS with the pod's SVID from the Workload API.
	if appCfg.FrontendTLS.FromWorkloadAPI && slices.Contains(services, "frontend") {
		stock, err := encryption.NewTLSConfigProviderFromConfig(tcfg.Global.TLS, metricsHandler, logger, nil)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		prov, closeTLS, err := svidtls.New(ctx, appCfg.WorkloadAPI, stock,
			tcfg.Global.TLS.Frontend.Server.RequireClientAuth, 30*time.Second)
		stop()
		if err != nil {
			return err
		}
		defer func() { _ = closeTLS() }()
		serverOpts = append(serverOpts, temporal.WithTLSConfigFactory(prov))
	}

	// Optional RDS IAM auth: load Temporal's config here so we can hook the
	// SQL stores, then hand the result to the server.
	if appCfg.DatabaseIAM.Enabled {
		mgr, err := setupDatabaseIAM(appCfg.DatabaseIAM, tcfg, logger, metricsHandler)
		if err != nil {
			return err
		}
		defer mgr.Close()
	}

	opts := []temporal.ServerOption{
		// Without ForServices the server starts NO services (upstream skips any
		// service not named), so the process would run no frontend/history/
		// matching/worker and silently idle. Honor TEMPORAL_SERVICES as the
		// stock image does, defaulting to the full set.
		temporal.ForServices(services),
		temporal.WithConfig(tcfg),
		temporal.WithLogger(logger),
		temporal.WithCustomMetricsHandler(metricsHandler),
	}
	opts = append(opts, serverOpts...)
	s, err := temporal.NewServer(opts...)
	if err != nil {
		return err
	}

	if err := s.Start(); err != nil {
		return err
	}
	<-temporal.InterruptCh()
	return s.Stop()
}

// stockAuthorizationOptions builds the authorizer, claim mapper and audience
// mapper from Temporal's global.authorization, as the stock server does.
func stockAuthorizationOptions(tcfg *config.Config, logger log.Logger) ([]temporal.ServerOption, error) {
	authorizer, err := authorization.GetAuthorizerFromConfig(&tcfg.Global.Authorization)
	if err != nil {
		return nil, fmt.Errorf("instantiating authorizer: %w", err)
	}
	claimMapper, err := authorization.GetClaimMapperFromConfig(&tcfg.Global.Authorization, logger)
	if err != nil {
		return nil, fmt.Errorf("instantiating claim mapper: %w", err)
	}
	audienceMapper, err := authorization.GetAudienceMapperFromConfig(&tcfg.Global.Authorization)
	if err != nil {
		return nil, fmt.Errorf("instantiating audience mapper: %w", err)
	}
	return []temporal.ServerOption{
		temporal.WithAuthorizer(authorizer),
		temporal.WithClaimMapper(func(*config.Config) authorization.ClaimMapper { return claimMapper }),
		temporal.WithAudienceGetter(func(*config.Config) authorization.JWTAudienceMapper { return audienceMapper }),
	}, nil
}

// setupDatabaseIAM points every SQL store in tcfg at the cached RDS IAM token.
// The caller must Close the returned Manager.
func setupDatabaseIAM(iam spiffeconfig.DatabaseIAMConfig, tcfg *config.Config, logger log.Logger, mh metrics.Handler) (*dbauth.Manager, error) {
	region := iam.Region
	if region == "" {
		region = os.Getenv("AWS_REGION")
	}
	if region == "" {
		return nil, errors.New("databaseIAM: region is unset and AWS_REGION is empty")
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background(),
		awsconfig.WithRegion(region),
		// Refresh IRSA credentials 5 minutes early, so a token is never
		// signed with credentials that are about to expire.
		awsconfig.WithCredentialsCacheOptions(func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = 5 * time.Minute
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("databaseIAM: loading AWS config: %w", err)
	}
	mgr := dbauth.NewManager(region, awsCfg.Credentials, iam.RefreshInterval, func(err error) {
		logger.Error("RDS IAM token refresh failed; keeping the previous token", tag.Error(err))
	}).WithMetrics(mh)
	if err := mgr.Apply(tcfg); err != nil {
		mgr.Close()
		return nil, fmt.Errorf("databaseIAM: %w", err)
	}
	return mgr, nil
}

// takesClientCalls reports whether any named service accepts client calls, and
// so runs the claim mapper against real tokens.
func takesClientCalls(services []string) bool {
	for _, s := range services {
		if s == "frontend" || s == "internal-frontend" {
			return true
		}
	}
	return false
}

// clientServiceName is the service_name metric tag for the authorizer: the
// client-facing services this process runs, joined by commas.
func clientServiceName(services []string) string {
	var names []string
	for _, s := range services {
		if s == "frontend" || s == "internal-frontend" {
			names = append(names, s)
		}
	}
	return strings.Join(names, ",")
}

// servicesToStart returns the service names this process should run. It reads
// EnvServices as a comma-separated list, trimming blanks, and falls back to
// temporal.DefaultServices (frontend, history, matching, worker) when unset or
// empty — matching the stock server's --service/TEMPORAL_SERVICES behavior.
func servicesToStart() []string {
	raw := os.Getenv(EnvServices)
	if strings.TrimSpace(raw) == "" {
		return temporal.DefaultServices
	}
	var names []string
	for part := range strings.SplitSeq(raw, ",") {
		if name := strings.TrimSpace(part); name != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return temporal.DefaultServices
	}
	return names
}
