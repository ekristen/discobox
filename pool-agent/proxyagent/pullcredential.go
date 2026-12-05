package proxyagent

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"

	"github.com/discobox-ai/discobox/pkg/layout"
	"github.com/discobox-ai/discobox/proxy"
)

// pullClient is the pool agent's own client to the control plane, for
// ResolveForPull. The proxy unit finds its transport in its environment
// (controlPlaneHTTPClient); the agent reads its own from the bootstrap file,
// so it hands this package the client it built from it.
var pullClient atomic.Pointer[http.Client]

// SetPullResolveClient is the client ResolveForPull reaches the control plane
// with: the pool agent's own, over the transport its bootstrap names.
func SetPullResolveClient(client *http.Client) {
	pullClient.Store(client)
}

// ResolveForPull resolves one of a sandbox's sentinels for this pool's own
// pull of the sandbox's source (ADR 26-12-04-512 §2): through the resolver the
// proxy uses, against the control plane's resolve-sandbox-secret, with the
// same renewal. The value is the caller's to spend on that one pull; it is
// never written or logged here. secretID names what was spent.
func ResolveForPull(ctx context.Context, root layout.Root, projectID, poolID, sandboxID, sentinel, host string) (value, secretID string, err error) {
	client := pullClient.Load()
	if client == nil {
		return "", "", errors.New("resolve for pull: no control plane client")
	}
	resolver := newSecretResolver(root, projectID, poolID)
	resolver.client = client
	resolved, err := resolver.Resolve(ctx, proxy.SecretResolveRequest{ClientID: sandboxID, Sentinel: sentinel, Host: host})
	if err != nil {
		return "", "", err
	}
	return resolved.Value, resolved.SecretID, nil
}
