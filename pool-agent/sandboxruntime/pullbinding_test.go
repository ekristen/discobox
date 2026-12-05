package sandboxruntime

import (
	"testing"
	"time"

	workerapi "github.com/discobox-ai/discobox/pool-agent/api/gen"
	workerapimodel "github.com/discobox-ai/discobox/pool-agent/api/model"
)

func pullRequestWith(grants map[string][]workerapimodel.SentinelGrant) *workerapimodel.PoolSandboxCreateRequest {
	sentinels := make([]string, 0, len(grants))
	for sentinel := range grants {
		sentinels = append(sentinels, sentinel)
	}
	return &workerapimodel.PoolSandboxCreateRequest{
		Sentinels:      workerapi.NewOptNilStringArray(sentinels),
		SentinelGrants: workerapi.NewOptNilPoolSandboxCreateRequestSentinelGrants(grants),
	}
}

func grantOf(routes ...workerapimodel.SentinelRoute) []workerapimodel.SentinelGrant {
	return []workerapimodel.SentinelGrant{{Lists: [][]workerapimodel.SentinelRoute{routes}}}
}

func TestPullSentinel(t *testing.T) {
	now := time.Now().UTC()
	const host, path = "forge.example", "lab/repo.git"
	readOnly := grantOf(
		workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/lab/repo.git/info/refs"}, Methods: []string{"GET"}},
		workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/lab/repo.git/git-upload-pack"}, Methods: []string{"POST"}},
	)
	readWrite := grantOf(
		workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/lab/repo.git/**"}},
		workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/api/v1/repos/lab/repo/**"}},
		workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/api/v1/user"}},
	)
	refsOnly := grantOf(workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/lab/repo.git/info/refs"}})
	otherRepo := grantOf(workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/lab/other.git/**"}})
	blocked := grantOf(
		workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/lab/repo.git/**"}},
		workerapimodel.SentinelRoute{Hosts: []string{host}, Paths: []string{"/lab/repo.git/git-upload-pack"}, Blocked: workerapi.NewOptBool(true)},
	)
	for _, tc := range []struct {
		name   string
		grants map[string][]workerapimodel.SentinelGrant
		want   string
	}{
		{"none", map[string][]workerapimodel.SentinelGrant{}, ""},
		{"admits both", map[string][]workerapimodel.SentinelGrant{"s-rw": readWrite}, "s-rw"},
		{"info refs alone is not enough", map[string][]workerapimodel.SentinelGrant{"s-refs": refsOnly}, ""},
		{"another repository is not a pull binding", map[string][]workerapimodel.SentinelGrant{"s-other": otherRepo}, ""},
		{"a blocked route refuses", map[string][]workerapimodel.SentinelGrant{"s-blocked": blocked}, ""},
		{"narrowest wins", map[string][]workerapimodel.SentinelGrant{"s-rw": readWrite, "s-ro": readOnly}, "s-ro"},
		{"tie breaks by sentinel", map[string][]workerapimodel.SentinelGrant{"s-b": readOnly, "s-a": readOnly}, "s-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PullSentinel(pullRequestWith(tc.grants), host, path, now); got != tc.want {
				t.Fatalf("PullSentinel = %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("expired grant admits nothing", func(t *testing.T) {
		past := now.Add(-time.Minute)
		expired := grantOf(readWrite[0].Lists[0]...)
		expired[0].ExpiresAt = workerapi.NewOptDateTime(past)
		if got := PullSentinel(pullRequestWith(map[string][]workerapimodel.SentinelGrant{"s": expired}), host, path, now); got != "" {
			t.Fatalf("PullSentinel = %q, want none", got)
		}
	})
	t.Run("raw binding is never a pull binding", func(t *testing.T) {
		req := pullRequestWith(map[string][]workerapimodel.SentinelGrant{"s-raw": readWrite})
		req.RawSecrets = workerapi.NewOptNilPoolSandboxCreateRequestRawSecrets(workerapi.PoolSandboxCreateRequestRawSecrets{"s-raw": {EnvName: "TOKEN"}})
		if got := PullSentinel(req, host, path, now); got != "" {
			t.Fatalf("PullSentinel = %q, want none", got)
		}
	})
}
