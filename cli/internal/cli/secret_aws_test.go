package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An aws secret is created from its flags, the secret access key read from a
// file, and shown without it (ADR 26-12-04-798).
func TestSecretCreateAWS(t *testing.T) {
	var posted map[string]any
	server := httptest.NewServer(ignoringPortProbe(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"secret-1","projectId":"project-1","name":"aws","type":"aws","maxBindingTTLSeconds":3600,"format":"ASIA{base32:16}","formatSet":true,` +
			`"aws":{"mode":"assume-role","accessKeyIdSuffix":"MPLE","roleArn":"arn:aws:iam::123456789012:role/discobox"},"createdAt":"2026-12-08T00:00:00Z","updatedAt":"2026-12-08T00:00:00Z"}`))
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, []byte("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := NewRootCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--server", server.URL, "--project", "project-1", "secret", "create", "--name", "aws", "--type", "aws",
		"--mode", "assume-role", "--access-key-id", "AKIAIOSFODNN7EXAMPLE", "--secret-access-key-file", keyFile,
		"--role-arn", "arn:aws:iam::123456789012:role/discobox", "--session-duration", "15m", "--route", "iam.amazonaws.com"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("create: %v\n%s", err, out.String())
	}
	if posted["type"] != "aws" {
		t.Fatalf("type = %v", posted["type"])
	}
	value, _ := posted["value"].(map[string]any)
	aws, _ := value["aws"].(map[string]any)
	//nolint:gosec // G101: AWS's published example key, not a credential.
	if aws["accessKeyId"] != "AKIAIOSFODNN7EXAMPLE" || aws["secretAccessKey"] != "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" ||
		aws["mode"] != "assume-role" || aws["durationSeconds"] != float64(900) || aws["roleArn"] != "arn:aws:iam::123456789012:role/discobox" {
		t.Fatalf("posted aws value = %#v", aws)
	}
	if !strings.Contains(out.String(), "AWS MODE") || !strings.Contains(out.String(), "MPLE") || strings.Contains(out.String(), "EXAMPLEKEY") {
		t.Fatalf("output:\n%s", out.String())
	}
}
