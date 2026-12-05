package proxyagent

import (
	"context"

	"github.com/discobox-ai/discobox/pkg/layout"
	"github.com/discobox-ai/discobox/proxy"
)

// ResolveForPull resolves one of a sandbox's sentinels for this pool's own
// pull of the sandbox's source (ADR 26-12-04-512 §2): through the resolver the
// proxy uses, against the control plane's resolve-sandbox-secret, with the
// same renewal. The value is the caller's to spend on that one pull; it is
// never written or logged here. secretID names what was spent.
func ResolveForPull(ctx context.Context, root layout.Root, projectID, poolID, sandboxID, sentinel, host string) (value, secretID string, err error) {
	resolved, err := newSecretResolver(root, projectID, poolID).Resolve(ctx, proxy.SecretResolveRequest{ClientID: sandboxID, Sentinel: sentinel, Host: host})
	if err != nil {
		return "", "", err
	}
	return resolved.Value, resolved.SecretID, nil
}
