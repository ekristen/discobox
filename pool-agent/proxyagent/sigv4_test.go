package proxyagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/discobox-ai/discobox/pkg/sigv4"
	"github.com/discobox-ai/discobox/proxy"
)

// A resolve for a signed request names its scope, and the answer is a key
// derived for it, never a value (ADR 26-12-04-798 §3).
func TestResolverAsksForASigningKeyByScope(t *testing.T) {
	root := withTestRoot(t)
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		_, _ = w.Write([]byte(`{"status":"approved","expiresAt":"` + exp + `","secretId":"sec_aws","sigv4":{"accessKeyId":"ASIAREAL","sessionToken":"tok","signingKey":"0a0b"}}`))
	}))
	defer srv.Close()
	if err := WriteResolveContext(root, testProjectID, testPoolID, srv.URL, "tok-123"); err != nil {
		t.Fatal(err)
	}
	resolver := newSecretResolver(root, testProjectID, testPoolID)
	scope := sigv4.Scope{Date: "20261204", Region: "us-east-1", Service: "iam"}
	res, err := resolver.Resolve(context.Background(), proxy.SecretResolveRequest{ClientID: "sb-1", Sentinel: "ASIASENT", Host: "iam.amazonaws.com", Scope: scope})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res.Value != "" || res.SigV4 == nil || res.SigV4.AccessKeyID != "ASIAREAL" || res.SigV4.SessionToken != "tok" || string(res.SigV4.Key) != "\x0a\x0b" {
		t.Fatalf("result = %#v", res)
	}
	wantScope := map[string]any{"date": "20261204", "region": "us-east-1", "service": "iam"}
	got, _ := gotBody["scope"].(map[string]any)
	for k, v := range wantScope {
		if got[k] != v {
			t.Fatalf("scope sent = %v, want %v", gotBody["scope"], wantScope)
		}
	}
}
