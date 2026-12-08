package proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/discobox-ai/discobox/pkg/sigv4"
	"github.com/discobox-ai/discobox/proxy/internal/secrets"
)

const (
	awsSessionSentinel = sigv4.SessionKeyPrefix + "SENTINELSENTINEL"
	awsRealKeyID       = "ASIAREALREALREALREAL"
	awsRealSecret      = "realSecretAccessKeyrealSecretAccessKey00"
	awsRealToken       = "real-session-token"
)

// awsResolver answers an access key ID sentinel as an aws secret does: with a
// key derived for the scope asked for, never the secret.
type awsResolver struct {
	noGatewayHeaders
	reportLog
	mu     sync.Mutex
	scopes []sigv4.Scope
	// value makes it answer as a token secret does.
	value string
}

func (r *awsResolver) Gate(context.Context, secrets.GateRequest) (secrets.GateAdmission, error) {
	return secrets.GateAdmission{}, &secrets.GateRefusal{Reason: "no gate here"}
}

func (r *awsResolver) Authorize(context.Context, secrets.AuthorizeRequest) (secrets.Verdict, error) {
	return secrets.Verdict{Allow: true}, nil
}

func (r *awsResolver) Resolve(_ context.Context, req secrets.ResolveRequest) (secrets.ResolveResult, error) {
	r.mu.Lock()
	r.scopes = append(r.scopes, req.Scope)
	r.mu.Unlock()
	result := secrets.ResolveResult{ExpiresAt: time.Now().Add(time.Hour), SecretID: "sec-aws", Generation: "1"}
	if r.value != "" {
		result.Value = r.value
		return result, nil
	}
	if !req.Scope.Valid() {
		return secrets.ResolveResult{}, secrets.ErrDenied
	}
	result.SigV4 = &secrets.SigV4Credentials{AccessKeyID: awsRealKeyID, SessionToken: awsRealToken, Key: sigv4.DeriveKey(awsRealSecret, req.Scope)}
	return result, nil
}

func signedSandboxRequest(ctx context.Context, t *testing.T, url, body string, at time.Time) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if err := sigv4.Sign(req, awsSessionSentinel, sigv4.SecretKeySentinel(awsSessionSentinel), sigv4.SessionTokenSentinel(awsSessionSentinel),
		sigv4.Scope{Region: "us-east-1", Service: "iam"}, []string{"content-type", "host"}, sigv4.PayloadHash([]byte(body)), sigv4.EncodeTwice, at); err != nil {
		t.Fatal(err)
	}
	return req
}

// A request the sandbox signed with its sentinels reaches the upstream signed
// with the real key ID, the real session token, and a key derived for the
// scope, over exactly what the sandbox signed (ADR 26-12-04-798 §5).
func TestHTTPProxyResignsASandboxsSigV4Request(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const body = "Action=ListUsers&Version=2010-05-08"
	var hits atomic.Int32
	problems := make(chan string, 4)
	origin := newOrigin(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		received, _ := io.ReadAll(r.Body)
		signed, ok, err := sigv4.Parse(r)
		switch {
		case err != nil || !ok:
			problems <- "unsigned"
		case signed.AccessKeyID != awsRealKeyID:
			problems <- "key ID " + signed.AccessKeyID
		case r.Header.Get(sigv4.HeaderSecurityToken) != awsRealToken:
			problems <- "token " + r.Header.Get(sigv4.HeaderSecurityToken)
		case string(received) != body:
			problems <- "body " + string(received)
		default:
			r.Body = io.NopCloser(strings.NewReader(string(received)))
			if _, err := sigv4.Verify(r, signed, awsRealSecret, sigv4.PayloadHash(received)); err != nil {
				problems <- "signature: " + err.Error()
			}
		}
		_, _ = io.WriteString(w, "<ListUsersResponse/>")
	})
	defer origin.Close()

	resolver := &awsResolver{}
	_, client := startSecretProxy(ctx, t, awsSessionSentinel, resolver)

	// The sandbox's clock is a day off; the proxy signs at its own.
	resp, err := client.Do(signedSandboxRequest(ctx, t, origin.URL+"/", body, time.Now().Add(-24*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, answer)
	}
	select {
	case problem := <-problems:
		t.Fatalf("the upstream saw: %s", problem)
	default:
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if len(resolver.scopes) != 1 || resolver.scopes[0].Date != time.Now().UTC().Format(sigv4.DateFormat) || resolver.scopes[0].Service != "iam" {
		t.Fatalf("scopes asked for = %v, want today's iam", resolver.scopes)
	}
}

// A request changed after the sandbox signed it, a secret key sentinel on
// the wire, and a sentinel whose secret does not sign are each refused and
// never sent.
func TestHTTPProxyRefusesSigV4RequestsItCannotSign(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var hits atomic.Int32
	origin := newOrigin(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	})
	defer origin.Close()

	for _, tc := range []struct {
		name     string
		resolver *awsResolver
		mutate   func(*http.Request)
		reason   string
	}{
		{
			name:     "changed after signing",
			resolver: &awsResolver{},
			mutate:   func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
			reason:   "canonical request differs",
		},
		{
			name:     "secret key sentinel sent",
			resolver: &awsResolver{},
			mutate:   func(r *http.Request) { r.Header.Set("X-Leak", sigv4.SecretKeySentinel(awsSessionSentinel)) },
			reason:   "secret key sentinel sent",
		},
		{
			name:     "not an aws secret",
			resolver: &awsResolver{value: "a-token"},
			mutate:   func(*http.Request) {},
			reason:   "not an aws secret",
		},
		{
			name:     "another session token",
			resolver: &awsResolver{},
			mutate:   func(r *http.Request) { r.Header.Set(sigv4.HeaderSecurityToken, "something-else") },
			reason:   "session token",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client := startSecretProxy(ctx, t, awsSessionSentinel, tc.resolver)
			req := signedSandboxRequest(ctx, t, origin.URL+"/", "Action=ListUsers", time.Now())
			tc.mutate(req)
			before := hits.Load()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			answer, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(answer), tc.reason) {
				t.Fatalf("status = %d %s, want 403 naming %q", resp.StatusCode, answer, tc.reason)
			}
			if hits.Load() != before {
				t.Fatalf("a refused request reached the upstream")
			}
		})
	}
}

func TestScopeMisfitsHost(t *testing.T) {
	scope := sigv4.Scope{Date: "20261204", Region: "us-east-1", Service: "s3"}
	for host, misfits := range map[string]bool{
		"s3.us-east-1.amazonaws.com":            false,
		"bucket.s3.us-east-1.amazonaws.com":     false,
		"bucket.s3.eu-west-1.amazonaws.com":     true,
		"s3-eu-west-1.amazonaws.com":            true,
		"iam.amazonaws.com":                     false,
		"acct.r2.cloudflarestorage.com":         false,
		"ec2.us-gov-west-1.amazonaws.com":       true,
		"bucket.s3.cn-north-1.amazonaws.com.cn": true,
	} {
		if got := scopeMisfitsHost(host, scope) != ""; got != misfits {
			t.Errorf("scopeMisfitsHost(%s) = %v, want %v", host, got, misfits)
		}
	}
}

func (r *awsResolver) ResolveRaw(context.Context, secrets.RawRequest) (secrets.RawResult, error) {
	return secrets.RawResult{}, secrets.ErrDenied
}

func (r *awsResolver) BodyPlaces(context.Context, secrets.PlacesRequest) []string   { return nil }
func (r *awsResolver) InspectsMessages(context.Context, secrets.PlacesRequest) bool { return false }
