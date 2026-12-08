package sandboxes

import (
	"testing"

	"github.com/discobox-ai/discobox/pkg/sigv4"
	"github.com/discobox-ai/discobox/server/internal/model"
)

// An aws secret's row delivers its secret key and session token sentinels
// beside its access key ID's, and only the access key ID is a sentinel the
// pool swaps for (ADR 26-12-04-798 §2). A variable a row of its own delivers
// keeps that row's sentinel.
func TestSentinelDeliveryBringsAnAWSSecretsCompanions(t *testing.T) {
	session := sigv4.SessionKeyPrefix + "SENTINELSENTINEL"
	static := sigv4.StaticKeyPrefix + "SENTINELSENTINEL"
	rows := []model.SandboxSecret{
		{SecretID: "aws", EnvName: "AWS_ACCESS_KEY_ID", Sentinel: session},
		{SecretID: "r2", EnvName: "R2_ACCESS_KEY_ID", Sentinel: static},
		{SecretID: "tok", EnvName: "R2_SECRET_ACCESS_KEY", Sentinel: "TOKEN-SENTINEL"},
	}
	types := map[string]string{"aws": model.SecretTypeAWS, "r2": model.SecretTypeAWS, "tok": model.SecretTypeToken}
	sentinels, env, raw := sentinelDelivery(rows, types)
	if len(sentinels) != 3 || raw != nil {
		t.Fatalf("sentinels = %v, raw = %v", sentinels, raw)
	}
	want := map[string]string{
		"AWS_ACCESS_KEY_ID":     session,
		"AWS_SECRET_ACCESS_KEY": sigv4.SecretKeySentinel(session),
		"AWS_SESSION_TOKEN":     sigv4.SessionTokenSentinel(session),
		"R2_ACCESS_KEY_ID":      static,
		"R2_SECRET_ACCESS_KEY":  "TOKEN-SENTINEL",
	}
	if len(env) != len(want) {
		t.Fatalf("env = %v", env)
	}
	for name, value := range want {
		if env[name] != value {
			t.Fatalf("%s = %q, want %q", name, env[name], value)
		}
	}
}
