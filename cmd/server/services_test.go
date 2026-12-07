package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/log"
)

// Only the services that take client calls build the authorizer and claim
// mapper. History, matching and worker pods run as the stock image does.
func TestTakesClientCalls(t *testing.T) {
	t.Parallel()
	require.True(t, takesClientCalls([]string{"frontend"}))
	require.True(t, takesClientCalls([]string{"internal-frontend"}))
	require.True(t, takesClientCalls([]string{"history", "frontend"}))
	for _, s := range []string{"history", "matching", "worker"} {
		require.False(t, takesClientCalls([]string{s}), s)
	}
}

// The metric tag names the listener the process serves.
func TestClientServiceName(t *testing.T) {
	t.Parallel()
	require.Equal(t, "frontend", clientServiceName([]string{"frontend"}))
	require.Equal(t, "internal-frontend", clientServiceName([]string{"internal-frontend"}))
	require.Equal(t, "frontend,internal-frontend", clientServiceName([]string{"frontend", "history", "internal-frontend"}))
	require.Empty(t, clientServiceName([]string{"history"}))
}

// With authorizationEnabled false, Temporal's own global.authorization is
// honored as in the stock server: unset and "default" build, a bad name fails.
func TestStockAuthorizationOptions(t *testing.T) {
	t.Parallel()
	logger := log.NewNoopLogger()
	for _, name := range []string{"", "default"} {
		tcfg := &config.Config{}
		tcfg.Global.Authorization.Authorizer = name
		tcfg.Global.Authorization.ClaimMapper = name
		opts, err := stockAuthorizationOptions(tcfg, logger)
		require.NoError(t, err, name)
		require.Len(t, opts, 3, name)
	}
	tcfg := &config.Config{}
	tcfg.Global.Authorization.Authorizer = "bogus"
	_, err := stockAuthorizationOptions(tcfg, logger)
	require.Error(t, err)
}
