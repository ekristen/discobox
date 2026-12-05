package sandboxruntime

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/discobox-ai/discobox/pkg/secretroute"
	workerapimodel "github.com/discobox-ai/discobox/pool-agent/api/model"
	"github.com/discobox-ai/discobox/pool-agent/proxyagent"
)

// PullSentinel is the sentinel of the binding this pool pulls a private
// source with when the anonymous pull was refused (ADR 26-12-04-512 §1): one
// of the sandbox's own, whose grants admit both requests a fetch makes against
// https://host/path, as the proxy would judge them. Of several, the one held
// to the fewest routes, then the least sentinel, so the same box always
// chooses the same. "" when none admits both: the source is then owed by a
// client, as before.
//
// The pool does not see a binding's level (ADR 26-10-27-880 §2), so the
// narrowest is judged by what the pool does see: how many routes its grants
// hold it to.
func PullSentinel(req *workerapimodel.PoolSandboxCreateRequest, host, path string, now time.Time) string {
	sentinels, _ := req.Sentinels.Get()
	if len(sentinels) == 0 {
		return ""
	}
	sentinelGrants, _ := req.SentinelGrants.Get()
	sentinelRoutes, _ := req.SentinelRoutes.Get()
	grants := proxySentinelGrants(sentinelGrants, sentinelRoutes)
	raw, _ := req.RawSecrets.Get()
	base := "https://" + host + "/" + path
	requests := []secretroute.Request{
		{Method: http.MethodGet, Host: host, URL: base + "/info/refs?service=git-upload-pack", Header: http.Header{}, At: []string{secretroute.InHeaders}},
		{Method: http.MethodPost, Host: host, URL: base + "/git-upload-pack", Header: http.Header{"Content-Type": {"application/x-git-upload-pack-request"}}, At: []string{secretroute.InHeaders}},
	}
	type candidate struct {
		sentinel string
		width    int
	}
	var candidates []candidate
	for _, sentinel := range sentinels {
		if _, isRaw := raw[sentinel]; isRaw {
			// A raw binding's value is handed to the sandbox, never swapped
			// (ADR 26-10-27-840); its sentinel resolves nothing here.
			continue
		}
		held := grants[sentinel]
		admits := true
		for _, request := range requests {
			if ok, _ := secretroute.DecideGrants(held, now, request); !ok {
				admits = false
				break
			}
		}
		if !admits {
			continue
		}
		width := 0
		for _, grant := range held {
			if !grant.Live(now) {
				continue
			}
			for _, list := range grant.Lists {
				width += len(list)
			}
		}
		candidates = append(candidates, candidate{sentinel: sentinel, width: width})
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].width != candidates[j].width {
			return candidates[i].width < candidates[j].width
		}
		return candidates[i].sentinel < candidates[j].sentinel
	})
	return candidates[0].sentinel
}

// ResolvePullSentinel resolves a sentinel PullSentinel chose, through the
// resolver this pool's proxy uses (ADR 26-12-04-512 §2).
func (r *sandboxCore) ResolvePullSentinel(ctx context.Context, sandboxID, sentinel, host string) (value, secretID string, err error) {
	return proxyagent.ResolveForPull(ctx, r.root, r.projectID, r.poolID, sandboxID, sentinel, host)
}
