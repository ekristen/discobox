package secrets_test

import (
	"context"
	"errors"
	"testing"

	"github.com/discobox-ai/discobox/server/internal/auth"
	"github.com/discobox-ai/discobox/server/internal/model"
)

// A secret named to answer a pull (ADR 26-12-04-512 §2) is lent whether or not
// the box holds it, and only within its own routes.
func TestResolveSecretForPull(t *testing.T) {
	svc, st := newResolveFixture(t)
	ctx := context.Background()
	createSandbox(t, st, "sbx-1", "pool-1")
	sb, err := st.GetSandbox(ctx, "project-1", "sbx-1")
	if err != nil {
		t.Fatalf("get sandbox: %v", err)
	}
	const remote = "https://forge.example/lab/repo.git"
	anywhere := mustSecret(t, st, "reader", "tok-reader")

	elsewhere := mustSecret(t, st, "openai", "tok-openai")
	elsewhere.Routes = []model.SecretRoute{{Hosts: []string{"api.openai.com"}}}
	if err := st.UpdateSecret(ctx, elsewhere); err != nil {
		t.Fatalf("update secret: %v", err)
	}
	anonymous := mustSecret(t, st, "inline", "tok-inline")
	anonymous.Anonymous = true
	if err := st.UpdateSecret(ctx, anonymous); err != nil {
		t.Fatalf("update secret: %v", err)
	}

	token, id, err := svc.ResolveSecretForPull(ctx, sb, "reader", remote)
	if err != nil || token != "tok-reader" || id != anywhere.ID {
		t.Fatalf("by name: token=%q id=%q err=%v", token, id, err)
	}
	if token, _, err := svc.ResolveSecretForPull(ctx, sb, anywhere.ID, remote); err != nil || token != "tok-reader" {
		t.Fatalf("by ID: token=%q err=%v", token, err)
	}

	refused := map[string]struct {
		ctx    context.Context
		ref    string
		remote string
		status int
	}{
		"a discobox names it":        {auth.WithPrincipal(ctx, auth.Principal{Type: auth.PrincipalTypeSandbox, SandboxID: "sbx-2"}), "reader", remote, 403},
		"its routes refuse the host": {ctx, "openai", remote, 403},
		"anonymous":                  {ctx, "inline", remote, 404},
		"unknown":                    {ctx, "nope", remote, 404},
		"not HTTPS":                  {ctx, "reader", "ssh://git@forge.example/lab/repo.git", 400},
	}
	for name, tc := range refused {
		token, _, err := svc.ResolveSecretForPull(tc.ctx, sb, tc.ref, tc.remote)
		if err == nil || token != "" {
			t.Errorf("%s: token=%q err=%v, want refused", name, token, err)
			continue
		}
		var status interface{ StatusCode() int }
		if !errors.As(err, &status) || status.StatusCode() != tc.status {
			t.Errorf("%s: err=%v, want status %d", name, err, tc.status)
		}
	}
}
