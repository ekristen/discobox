package sandboxcreate

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	apiclientgen "github.com/discobox-ai/discobox/api/gen"
	apimodel "github.com/discobox-ai/discobox/api/model"
)

func TestGitCredentialsSecretPolicy(t *testing.T) {
	t.Setenv("DISCOBOX", "")
	for _, ok := range []string{"secret:reader", "secret:sec_abc123"} {
		var p GitCredentials
		if err := p.Set(ok); err != nil {
			t.Fatalf("Set(%q) = %v", ok, err)
		}
		if name, isSecret := p.Secret(); !isSecret || name != strings.TrimPrefix(ok, "secret:") {
			t.Fatalf("Secret() = %q, %v", name, isSecret)
		}
	}
	for _, bad := range []string{"secret:", "secret: reader", "secret", "token:reader"} {
		var p GitCredentials
		if err := p.Set(bad); err == nil {
			t.Fatalf("Set(%q) accepted", bad)
		}
	}
	if _, isSecret := GitCredentialsLend.Secret(); isSecret {
		t.Fatal("lend reads as a secret")
	}
	t.Setenv("DISCOBOX", "1")
	if err := GitCredentials("secret:reader").Validate(); err == nil {
		t.Fatal("a discobox named a secret to pull with")
	}
}

// secretPullClient answers the pull a named secret asks for.
type secretPullClient struct {
	*awaitClient
	bodies []apimodel.PullSandboxSourceBody
	answer apiclientgen.PullSandboxSourceRes
}

func (c *secretPullClient) PullSandboxSource(_ context.Context, body *apimodel.PullSandboxSourceBody, _ apiclientgen.PullSandboxSourceParams) (apiclientgen.PullSandboxSourceRes, error) {
	c.bodies = append(c.bodies, *body)
	return c.answer, nil
}

// secret:NAME answers needs_credential with the name alone: no question, no
// credential helper, no credential of this machine's, and no fallback when the
// control plane refuses (ADR 26-12-04-512 §§1, 4).
func TestSecretPolicySendsTheNameAndNeverFallsBack(t *testing.T) {
	t.Setenv("DISCOBOX", "")
	previous := clientGitCacheRoot
	root := t.TempDir()
	clientGitCacheRoot = func() (string, error) { return root, nil }
	t.Cleanup(func() { clientGitCacheRoot = previous })
	owed := []apimodel.SandboxRuntime{{State: apiclientgen.SandboxRuntimeStatePending, SourceDeliveries: apiclientgen.NewOptSandboxRuntimeSourceDeliveries(apiclientgen.SandboxRuntimeSourceDeliveries{"primary": {Status: "needs_credential"}})}}
	options := DeliveryOptions{
		Credentials:       "secret:reader",
		RunCredential:     func(context.Context, *exec.Cmd) error { t.Fatal("helper invoked"); return nil },
		ConfirmCredential: func(context.Context, string) (bool, error) { t.Fatal("asked"); return false, nil },
	}

	c := &secretPullClient{awaitClient: &awaitClient{runtimes: owed}, answer: &apimodel.Sandbox{}}
	d := cacheDelivery{client: c, sandboxID: "sbx_1", options: options, report: func(Step) {}}
	done, err := d.waitForPull(t.Context(), "primary", "https://forge.example/repo.git", "1111111111111111111111111111111111111111")
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if len(c.bodies) != 1 || c.bodies[0].Secret.Or("") != "reader" || c.bodies[0].Username.IsSet() || c.bodies[0].Password.IsSet() {
		t.Fatalf("bodies = %+v, want the secret's name alone", c.bodies)
	}

	refused := &apiclientgen.ErrorModelStatusCode{StatusCode: 401, Response: apiclientgen.ErrorModel{Detail: apiclientgen.NewOptString("the remote refused secret reader")}}
	c = &secretPullClient{awaitClient: &awaitClient{runtimes: owed}, answer: refused}
	d = cacheDelivery{client: c, sandboxID: "sbx_1", options: options, report: func(Step) {}}
	done, err = d.waitForPull(t.Context(), "primary", "https://forge.example/repo.git", "1111111111111111111111111111111111111111")
	if done || err == nil || !strings.Contains(err.Error(), "refused secret reader") || !strings.Contains(err.Error(), "sbx_1") {
		t.Fatalf("done=%v err=%v, want the refusal and how to deliver later", done, err)
	}
	if len(c.bodies) != 1 {
		t.Fatalf("pulled %d times, want one and no retry", len(c.bodies))
	}
}
