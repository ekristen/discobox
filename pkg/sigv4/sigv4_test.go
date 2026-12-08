package sigv4_test

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/discobox-ai/discobox/pkg/sigv4"
)

// The examples AWS publishes in its SigV4 documentation and test suite.
//
//nolint:gosec // G101: AWS's published example key, not a credential.
const (
	exampleKeyID  = "AKIDEXAMPLE"
	exampleSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
)

func request(t *testing.T, method, rawURL string, headers map[string]string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		if strings.EqualFold(name, "host") {
			req.Host = value
			continue
		}
		req.Header.Set(name, value)
	}
	return req
}

func TestDeriveKeyMatchesAWSExample(t *testing.T) {
	key := sigv4.DeriveKey(exampleSecret, sigv4.Scope{Date: "20120215", Region: "us-east-1", Service: "iam"})
	if got, want := hex.EncodeToString(key), "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"; got != want {
		t.Fatalf("key = %s, want %s", got, want)
	}
}

func TestSignatureMatchesAWSExamples(t *testing.T) {
	scope := sigv4.Scope{Date: "20150830", Region: "us-east-1", Service: "service"}
	//nolint:gosec // G101: AWS's published example keys, not credentials.
	cases := []struct {
		name          string
		method, url   string
		headers       map[string]string
		signedHeaders []string
		payloadHash   string
		scope         sigv4.Scope
		secret        string
		encoding      sigv4.Encoding
		want          string
	}{
		{
			name: "get-vanilla", method: "GET", url: "https://example.amazonaws.com/",
			headers:       map[string]string{"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z"},
			signedHeaders: []string{"host", "x-amz-date"}, payloadHash: sigv4.EmptyPayloadHash, scope: scope, secret: exampleSecret,
			want: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		},
		{
			name: "get-vanilla-query-order-key-case", method: "GET", url: "https://example.amazonaws.com/?Param2=value2&Param1=value1",
			headers:       map[string]string{"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z"},
			signedHeaders: []string{"host", "x-amz-date"}, payloadHash: sigv4.EmptyPayloadHash, scope: scope, secret: exampleSecret,
			want: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
		},
		{
			name: "post-x-www-form-urlencoded", method: "POST", url: "https://example.amazonaws.com/",
			headers:       map[string]string{"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z", "Content-Type": "application/x-www-form-urlencoded"},
			signedHeaders: []string{"content-type", "host", "x-amz-date"}, payloadHash: sigv4.PayloadHash([]byte("Param1=value1")), scope: scope, secret: exampleSecret,
			want: "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a",
		},
		{
			name: "iam ListUsers", method: "GET", url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
			headers: map[string]string{
				"Host": "iam.amazonaws.com", "X-Amz-Date": "20150830T123600Z",
				"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
			},
			signedHeaders: []string{"content-type", "host", "x-amz-date"}, payloadHash: sigv4.EmptyPayloadHash,
			scope: sigv4.Scope{Date: "20150830", Region: "us-east-1", Service: "iam"}, secret: exampleSecret,
			want: "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
		},
		{
			name: "s3 GetObject", method: "GET", url: "https://examplebucket.s3.amazonaws.com/test.txt",
			headers: map[string]string{
				"Host": "examplebucket.s3.amazonaws.com", "X-Amz-Date": "20130524T000000Z",
				"Range": "bytes=0-9", "X-Amz-Content-Sha256": sigv4.EmptyPayloadHash,
			},
			signedHeaders: []string{"host", "range", "x-amz-content-sha256", "x-amz-date"}, payloadHash: sigv4.EmptyPayloadHash,
			scope:  sigv4.Scope{Date: "20130524", Region: "us-east-1", Service: "s3"},
			secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", encoding: sigv4.EncodeOnce,
			want: "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := request(t, tc.method, tc.url, tc.headers)
			canonical, err := sigv4.Canonicalize(req, tc.signedHeaders, tc.payloadHash, tc.encoding, false)
			if err != nil {
				t.Fatal(err)
			}
			got := sigv4.Signature(sigv4.DeriveKey(tc.secret, tc.scope), sigv4.StringToSign(tc.headers["X-Amz-Date"], tc.scope, canonical))
			if got != tc.want {
				t.Fatalf("signature = %s, want %s\ncanonical:\n%s", got, tc.want, canonical)
			}
		})
	}
}

func TestPresignedMatchesAWSExample(t *testing.T) {
	raw := "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host" +
		"&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	req := request(t, "GET", raw, map[string]string{"Host": "examplebucket.s3.amazonaws.com"})
	signed, ok, err := sigv4.Parse(req)
	if err != nil || !ok || !signed.Presigned {
		t.Fatalf("Parse = %+v, %v, %v", signed, ok, err)
	}
	encoding, err := sigv4.Verify(req, signed, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", sigv4.UnsignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	if encoding != sigv4.EncodeTwice {
		// A path with nothing to escape reads the same either way; the first
		// tried wins.
		t.Fatalf("encoding = %v", encoding)
	}
}

func TestParseHeaderForm(t *testing.T) {
	req := request(t, "GET", "https://iam.amazonaws.com/", map[string]string{
		"Authorization": "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20261204/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc",
		"X-Amz-Date":    "20261204T153000Z",
	})
	signed, ok, err := sigv4.Parse(req)
	if err != nil || !ok {
		t.Fatalf("Parse: %v %v", ok, err)
	}
	if signed.AccessKeyID != "ASIAEXAMPLE" || signed.Scope.Service != "iam" || signed.Scope.Region != "us-east-1" || signed.Signature != "abc" || signed.Date != "20261204T153000Z" {
		t.Fatalf("signed = %+v", signed)
	}

	bearer := request(t, "GET", "https://example.com/", map[string]string{"Authorization": "Bearer x"})
	if _, ok, err := sigv4.Parse(bearer); ok || err != nil {
		t.Fatalf("a bearer token read as SigV4: %v %v", ok, err)
	}
	bad := request(t, "GET", "https://example.com/", map[string]string{
		"Authorization": "AWS4-HMAC-SHA256 Credential=K/2026/us-east-1/iam/aws4_request, SignedHeaders=host, Signature=a",
		"X-Amz-Date":    "20261204T153000Z",
	})
	if _, ok, err := sigv4.Parse(bad); !ok || err == nil {
		t.Fatalf("a malformed scope read: %v %v", ok, err)
	}
}

// signAsSandbox signs req the way a sandbox's SDK does, with sentinels.
func signAsSandbox(t *testing.T, req *http.Request, keyID string, session bool, service string, signedHeaders []string, payloadHash string, encoding sigv4.Encoding, at time.Time) {
	t.Helper()
	token := ""
	if session {
		token = sigv4.SessionTokenSentinel(keyID)
	}
	if err := sigv4.Sign(req, keyID, sigv4.SecretKeySentinel(keyID), token, sigv4.Scope{Region: "us-east-1", Service: service}, signedHeaders, payloadHash, encoding, at); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyAndResign(t *testing.T) {
	sandboxClock := time.Date(2026, 12, 4, 15, 30, 0, 0, time.UTC)
	proxyClock := sandboxClock.Add(90 * time.Second)
	realSecret := "realSecretAccessKeyrealSecretAccessKey00"

	for _, tc := range []struct {
		name     string
		session  bool
		service  string
		rawURL   string
		encoding sigv4.Encoding
	}{
		{name: "session iam", session: true, service: "iam", rawURL: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", encoding: sigv4.EncodeTwice},
		{name: "static s3 with a key needing escapes", service: "s3", rawURL: "https://bucket.s3.us-east-1.amazonaws.com/a%20b/c%2Bd~e", encoding: sigv4.EncodeOnce},
		{name: "static non-s3 with escapes", service: "lambda", rawURL: "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/arn%3Aaws%3Alambda/invocations", encoding: sigv4.EncodeTwice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyID := sigv4.StaticKeyPrefix + "SENTINELSENTINEL"
			if tc.session {
				keyID = sigv4.SessionKeyPrefix + "SENTINELSENTINEL"
			}
			req := request(t, "GET", tc.rawURL, map[string]string{"Content-Type": "application/json"})
			req.Host = req.URL.Host
			signAsSandbox(t, req, keyID, tc.session, tc.service, []string{"content-type", "host"}, sigv4.EmptyPayloadHash, tc.encoding, sandboxClock)

			signed, ok, err := sigv4.Parse(req)
			if err != nil || !ok {
				t.Fatalf("Parse: %v %v", ok, err)
			}
			if signed.AccessKeyID != keyID {
				t.Fatalf("key ID = %q", signed.AccessKeyID)
			}
			encoding, err := sigv4.Verify(req, signed, sigv4.SecretKeySentinel(keyID), sigv4.EmptyPayloadHash)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if strings.Contains(tc.rawURL, "%") && encoding != tc.encoding {
				t.Fatalf("encoding = %v, want %v", encoding, tc.encoding)
			}

			scope := sigv4.Scope{Date: proxyClock.Format(sigv4.DateFormat), Region: signed.Scope.Region, Service: signed.Scope.Service}
			creds := sigv4.Credentials{AccessKeyID: "AKIAREALREALREALREAL", Key: sigv4.DeriveKey(realSecret, scope), Scope: scope}
			if tc.session {
				creds.AccessKeyID, creds.SessionToken = "ASIAREALREALREALREAL", "real-session-token"
			}
			if err := sigv4.Resign(req, signed, encoding, sigv4.EmptyPayloadHash, creds, proxyClock); err != nil {
				t.Fatalf("Resign: %v", err)
			}
			if got := req.Header.Get(sigv4.HeaderSecurityToken); got != creds.SessionToken {
				t.Fatalf("security token = %q, want %q", got, creds.SessionToken)
			}
			// What AWS does: read the signature and check it with the real
			// secret.
			resigned, _, err := sigv4.Parse(req)
			if err != nil {
				t.Fatal(err)
			}
			if resigned.AccessKeyID != creds.AccessKeyID || resigned.Date != proxyClock.Format(sigv4.TimeFormat) {
				t.Fatalf("resigned = %+v", resigned)
			}
			if _, err := sigv4.Verify(req, resigned, realSecret, sigv4.EmptyPayloadHash); err != nil {
				t.Fatalf("the real secret does not verify the new signature: %v", err)
			}
			if !tc.session && strings.Contains(strings.Join(resigned.SignedHeaders, ";"), "x-amz-security-token") {
				t.Fatalf("a static key signed a session token header")
			}
		})
	}
}

func TestVerifyRefusesAChangedRequest(t *testing.T) {
	keyID := sigv4.StaticKeyPrefix + "SENTINELSENTINEL"
	req := request(t, "GET", "https://iam.amazonaws.com/?Action=ListUsers", nil)
	req.Host = req.URL.Host
	signAsSandbox(t, req, keyID, false, "iam", []string{"host"}, sigv4.EmptyPayloadHash, sigv4.EncodeTwice, time.Now())
	signed, _, err := sigv4.Parse(req)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.RawQuery = "Action=DeleteUser"
	if _, err := sigv4.Verify(req, signed, sigv4.SecretKeySentinel(keyID), sigv4.EmptyPayloadHash); !errors.Is(err, sigv4.ErrSignatureMismatch) {
		t.Fatalf("Verify = %v, want a mismatch", err)
	}
}

func TestResignPresigned(t *testing.T) {
	keyID := sigv4.SessionKeyPrefix + "SENTINELSENTINEL"
	at := time.Date(2026, 12, 4, 15, 30, 0, 0, time.UTC)
	scope := sigv4.Scope{Date: at.Format(sigv4.DateFormat), Region: "us-east-1", Service: "s3"}
	values := url.Values{
		sigv4.QueryAlgorithm:     {sigv4.Algorithm},
		sigv4.QueryCredential:    {keyID + "/" + scope.String()},
		sigv4.QueryDate:          {at.Format(sigv4.TimeFormat)},
		"X-Amz-Expires":          {"300"},
		sigv4.QuerySignedHeaders: {"host"},
		sigv4.QuerySecurityToken: {sigv4.SessionTokenSentinel(keyID)},
	}
	req := request(t, "GET", "https://bucket.s3.amazonaws.com/key?"+sigv4.EncodeQuery(values), nil)
	req.Host = req.URL.Host
	canonical, err := sigv4.Canonicalize(req, []string{"host"}, sigv4.UnsignedPayload, sigv4.EncodeOnce, true)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.RawQuery += "&X-Amz-Signature=" + sigv4.Signature(sigv4.DeriveKey(sigv4.SecretKeySentinel(keyID), scope), sigv4.StringToSign(at.Format(sigv4.TimeFormat), scope, canonical))

	signed, ok, err := sigv4.Parse(req)
	if err != nil || !ok {
		t.Fatalf("Parse: %v %v", ok, err)
	}
	encoding, err := sigv4.Verify(req, signed, sigv4.SecretKeySentinel(keyID), sigv4.UnsignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	realSecret := "realSecretAccessKeyrealSecretAccessKey00"
	creds := sigv4.Credentials{AccessKeyID: "ASIAREAL", SessionToken: "tok", Key: sigv4.DeriveKey(realSecret, scope), Scope: scope}
	if err := sigv4.Resign(req, signed, encoding, sigv4.UnsignedPayload, creds, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	resigned, _, err := sigv4.Parse(req)
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.Query().Get(sigv4.QuerySecurityToken) != "tok" {
		t.Fatalf("query = %s", req.URL.RawQuery)
	}
	if _, err := sigv4.Verify(req, resigned, realSecret, sigv4.UnsignedPayload); err != nil {
		t.Fatalf("the real secret does not verify the new signature: %v", err)
	}
}

func TestDeliveredEnv(t *testing.T) {
	session := sigv4.SessionKeyPrefix + "SENTINELSENTINEL"
	env := sigv4.DeliveredEnv("AWS_ACCESS_KEY_ID", session)
	if len(env) != 3 || env["AWS_SECRET_ACCESS_KEY"] != sigv4.SecretKeySentinel(session) || env["AWS_SESSION_TOKEN"] != sigv4.SessionTokenSentinel(session) {
		t.Fatalf("env = %v", env)
	}
	static := sigv4.StaticKeyPrefix + "SENTINELSENTINEL"
	env = sigv4.DeliveredEnv("R2_ACCESS_KEY_ID", static)
	if len(env) != 2 || env["R2_SECRET_ACCESS_KEY"] == "" {
		t.Fatalf("env = %v", env)
	}
	if len(sigv4.SecretKeySentinel(static)) != 40 {
		t.Fatalf("secret key sentinel is not 40 characters")
	}
	if sigv4.SecretKeySentinel(static) == sigv4.SecretKeySentinel(session) {
		t.Fatalf("two key IDs derived one secret key sentinel")
	}
}

func TestDeclaredPayloadHash(t *testing.T) {
	req := request(t, "PUT", "https://b.s3.amazonaws.com/k", map[string]string{"X-Amz-Content-Sha256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"})
	if _, _, err := sigv4.DeclaredPayloadHash(req); !errors.Is(err, sigv4.ErrSignedStreaming) {
		t.Fatalf("err = %v", err)
	}
	req.Header.Set("X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
	if hash, ok, err := sigv4.DeclaredPayloadHash(req); err != nil || !ok || hash != "STREAMING-UNSIGNED-PAYLOAD-TRAILER" {
		t.Fatalf("= %q %v %v", hash, ok, err)
	}
}
