package sandboxcreate

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedWithoutRemote(t *testing.T) {
	sha1 := "0fb112b58bdd9031e209d3fbb002ec94ab0f99bb"
	sha256 := "8d6e1b2276b2" + "0fb112b58bdd9031e209d3fbb002ec94ab0f99bb" + "0123456789ab"
	for _, tc := range []struct {
		ref string
		ok  bool
	}{
		{sha1, true},
		{sha256, true},
		{"main", false},
		{"0fb112b", false},
		{"0FB112B58BDD9031E209D3FBB002EC94AB0F99BB", false},
		{"v1.2.3", false},
	} {
		pinned, ok := pinnedWithoutRemote(tc.ref)
		if ok != tc.ok {
			t.Fatalf("pinnedWithoutRemote(%q) ok = %v, want %v", tc.ref, ok, tc.ok)
		}
		if ok && (pinned.commit != tc.ref || pinned.refType != runSourceRefTypeCommit) {
			t.Fatalf("pinnedWithoutRemote(%q) = %+v", tc.ref, pinned)
		}
	}
}

// A remote this machine can read (a public repository) lists nothing for a
// commit named in full, which is no ref: the commit pins to itself, and the
// remote's HEAD still names the default branch. Before, the create failed with
// "did not resolve to a commit".
func TestResolveAFullCommitOnAReadableRemote(t *testing.T) {
	ctx := context.Background()
	repo := newRunSourceTestRepo(t)
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(string(out))
	url := "file://" + filepath.ToSlash(repo)
	got, err := resolveRemoteGitRef(ctx, url, head, true, nil, nil)
	if err != nil {
		t.Fatalf("resolve %s@%s: %v", url, head, err)
	}
	if got.commit != head || got.refType != runSourceRefTypeCommit || got.defaultBranch == "" {
		t.Fatalf("resolve %s@%s = %+v, want the commit, pinned, with the default branch", url, head, got)
	}
	if _, err := resolveRemoteGitRef(ctx, url, "no-such-branch", true, nil, nil); err == nil {
		t.Fatal("a name that is no ref and no commit still fails")
	}
}
