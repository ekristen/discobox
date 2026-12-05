package sandboxcreate

import "testing"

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
