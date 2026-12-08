package secrets

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/discobox-ai/discobox/pkg/sigv4"
)

// ErrNotSigning is an access key ID sentinel whose secret answered with a
// value to swap rather than a key to sign with: not an aws secret, so the
// request it signed cannot be signed again (ADR 26-12-04-798).
var ErrNotSigning = errors.New("the credential is not an aws secret")

// SigV4Resolution is what a request signed with an aws sentinel is signed
// again with, and the secret that answered for it.
type SigV4Resolution struct {
	Credentials SigV4Credentials
	SecretID    string
	Generation  string
}

// ResolveSigV4 resolves clientID's access key ID sentinel for a request to
// host signed for scope (ADR 26-12-04-798 §3), cached per scope as a value is
// per host. It answers ErrDenied for a denial, ErrNotSigning for a secret
// that does not sign, and any other error for no answer through the retry
// window. Authorize it first: nothing is resolved for a request its routes
// refuse.
func (s *Swapper) ResolveSigV4(ctx context.Context, clientID, sentinel, host string, scope sigv4.Scope) (SigV4Resolution, error) {
	if !s.Active(clientID) {
		return SigV4Resolution{}, ErrDenied
	}
	st := s.settings.Load()
	if !st.watches(clientID, sentinel) {
		return SigV4Resolution{}, ErrDenied
	}
	key := cacheKey{clientID: clientID, sentinel: sentinel, host: extractHost(host), scope: scope}
	now := s.now()
	s.mu.Lock()
	if entry, ok := s.cache[key]; ok && now.Before(entry.expiresAt) {
		s.mu.Unlock()
		if entry.denied {
			return SigV4Resolution{}, ErrDenied
		}
		if !entry.refreshAt.IsZero() && !now.Before(entry.refreshAt) {
			s.triggerRefresh(key)
		}
		return resolutionOf(entry.sigv4, entry.secretID, entry.generation)
	}
	s.mu.Unlock()

	result, err := s.resolveRetrying(ctx, ResolveRequest{ClientID: clientID, Sentinel: sentinel, Host: key.host, Scope: scope}, time.Now().Add(st.resolveRetry))
	now = s.now()
	if err != nil {
		if errors.Is(err, ErrDenied) {
			s.store(key, cacheEntry{denied: true, expiresAt: now.Add(st.negTTL)})
		}
		return SigV4Resolution{}, err
	}
	if entry, cacheable := entryFor(st, result, now); cacheable && result.SigV4 != nil {
		s.store(key, entry)
	}
	return resolutionOf(result.SigV4, result.SecretID, result.Generation)
}

func resolutionOf(creds *SigV4Credentials, secretID, generation string) (SigV4Resolution, error) {
	if creds == nil || creds.AccessKeyID == "" || len(creds.Key) == 0 {
		return SigV4Resolution{}, ErrNotSigning
	}
	return SigV4Resolution{Credentials: *creds, SecretID: secretID, Generation: generation}, nil
}

// LeakedSecretKeySentinel reports whether any of texts carries the secret
// access key sentinel of one of clientID's aws sentinels. Nothing legitimate
// sends a secret access key, so one on the wire is something misusing it
// (ADR 26-12-04-798 §2).
func (s *Swapper) LeakedSecretKeySentinel(clientID string, texts ...string) bool {
	if !s.Active(clientID) {
		return false
	}
	for _, sentinel := range s.settings.Load().sentinels[clientID] {
		if !sigv4.KeyIDSentinel(sentinel) {
			continue
		}
		secret := sigv4.SecretKeySentinel(sentinel)
		if slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, secret) }) {
			return true
		}
	}
	return false
}
