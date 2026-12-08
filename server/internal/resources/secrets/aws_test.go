package secrets_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	apigen "github.com/discobox-ai/discobox/api/gen"
	"github.com/discobox-ai/discobox/pkg/sigv4"
	"github.com/discobox-ai/discobox/server/internal/model"
	resourcesecrets "github.com/discobox-ai/discobox/server/internal/resources/secrets"
	services "github.com/discobox-ai/discobox/server/internal/services"
	"github.com/discobox-ai/discobox/server/internal/store"
)

const (
	sourceKeyID  = "AKIASOURCESOURCE0000"
	sourceSecret = "sourceSecretAccessKeysourceSecretAccess0"
)

func createAWSSecret(t *testing.T, svc *resourcesecrets.Service, name string, value apigen.SecretAWSValue) *model.Secret {
	t.Helper()
	sec, err := svc.CreateSecret(context.Background(), "project-1", services.CreateSecretBody{
		Name:   name,
		Type:   apigen.CreateSecretBodyTypeAWS,
		Value:  apigen.SecretValue{AWS: apigen.NewOptSecretAWSValue(value)},
		Routes: apigen.NewOptNilSecretRouteInputArray([]apigen.SecretRouteInput{{Hosts: []string{"*"}}}),
	})
	if err != nil {
		t.Fatalf("create aws secret: %v", err)
	}
	return sec
}

// awsBox gives sb-1 an aws secret in AWS_ACCESS_KEY_ID, and answers the
// access key ID sentinel it holds.
func awsBox(t *testing.T, svc *resourcesecrets.Service, st *store.Store, sec *model.Secret) string {
	t.Helper()
	createSandbox(t, st, "sb-1", "pool-1")
	keyID := sec.Format[:4] + "SENTINELSENTINEL"
	mustDeliver(t, st, "sb-1", sec.ID, "AWS_ACCESS_KEY_ID", keyID)
	return keyID
}

func today() sigv4.Scope {
	return sigv4.Scope{Date: time.Now().UTC().Format(sigv4.DateFormat), Region: "us-east-1", Service: "s3"}
}

func TestAWSSecretIsDescribedNeverShown(t *testing.T) {
	svc, _ := newResolveFixture(t)
	sec := createAWSSecret(t, svc, "r2", apigen.SecretAWSValue{AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeStatic})
	if sec.Type != model.SecretTypeAWS || sec.Format != sigv4.StaticKeyFormat || !sec.FormatSet {
		t.Fatalf("secret = %+v", sec)
	}
	if sec.AWS == nil || sec.AWS.Mode != model.AWSModeStatic || sec.AWS.AccessKeyIDSuffix != "0000" {
		t.Fatalf("summary = %+v", sec.AWS)
	}

	role := createAWSSecret(t, svc, "aws", apigen.SecretAWSValue{
		AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeAssumeRole,
		RoleArn: apigen.NewOptString("arn:aws:iam::123456789012:role/discobox"),
	})
	if role.Format != sigv4.SessionKeyFormat {
		t.Fatalf("an assume-role secret's sentinel is %q, want a session's", role.Format)
	}
}

func TestAWSSecretRefusals(t *testing.T) {
	svc, _ := newResolveFixture(t)
	ctx := context.Background()
	good := apigen.SecretAWSValue{AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeStatic}
	for name, body := range map[string]services.CreateSecretBody{
		"no aws value":         {Name: "a", Type: apigen.CreateSecretBodyTypeAWS, Value: apigen.SecretValue{Token: apigen.NewOptString("x")}},
		"aws value on a token": {Name: "b", Type: apigen.CreateSecretBodyTypeToken, Value: apigen.SecretValue{Token: apigen.NewOptString("x"), AWS: apigen.NewOptSecretAWSValue(good)}},
		"raw":                  {Name: "c", Type: apigen.CreateSecretBodyTypeAWS, Value: apigen.SecretValue{AWS: apigen.NewOptSecretAWSValue(good)}, AllowRaw: apigen.NewOptBool(true)},
		"assume-role, no role": {Name: "d", Type: apigen.CreateSecretBodyTypeAWS, Value: apigen.SecretValue{AWS: apigen.NewOptSecretAWSValue(apigen.SecretAWSValue{AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeAssumeRole})}},
		"static with a role":   {Name: "e", Type: apigen.CreateSecretBodyTypeAWS, Value: apigen.SecretValue{AWS: apigen.NewOptSecretAWSValue(apigen.SecretAWSValue{AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeStatic, RoleArn: apigen.NewOptString("arn:aws:iam::123456789012:role/x")})}},
		"a session too long":   {Name: "f", Type: apigen.CreateSecretBodyTypeAWS, Value: apigen.SecretValue{AWS: apigen.NewOptSecretAWSValue(apigen.SecretAWSValue{AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeAssumeRole, RoleArn: apigen.NewOptString("arn:aws:iam::123456789012:role/x"), DurationSeconds: apigen.NewOptInt64(7200)})}},
		"no secret access key": {Name: "g", Type: apigen.CreateSecretBodyTypeAWS, Value: apigen.SecretValue{AWS: apigen.NewOptSecretAWSValue(apigen.SecretAWSValue{AccessKeyId: sourceKeyID, Mode: apigen.SecretAWSValueModeStatic})}},
	} {
		if _, err := svc.CreateSecret(ctx, "project-1", body); err == nil {
			t.Errorf("%s: created", name)
		}
	}
}

func TestAWSBindingIsDeliveredInAnAccessKeyIDVariable(t *testing.T) {
	svc, st := newResolveFixture(t)
	ctx := context.Background()
	sec := createAWSSecret(t, svc, "r2", apigen.SecretAWSValue{AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeStatic})
	createSandbox(t, st, "sb-1", "pool-1")
	for env, ok := range map[string]bool{"AWS_ACCESS_KEY_ID": true, "R2_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": false, "TOKEN": false} {
		_, err := svc.CreateSecretBinding(ctx, "project-1", services.CreateSecretBindingBody{
			Secret: sec.ID, TargetKind: apigen.CreateSecretBindingBodyTargetKindSandbox, Target: apigen.NewOptString("sb-1"),
			Use: apigen.NewOptBool(true), EnvVar: apigen.NewOptString(env), TtlSeconds: apigen.NewOptInt64(600),
		})
		if (err == nil) != ok {
			t.Errorf("binding in %s: err = %v, want allowed %v", env, err, ok)
		}
	}
}

// A static secret resolves, for a scope, to its key ID and the key derived
// from its secret for that scope; with no scope, or a scope off today, to
// nothing (ADR 26-12-04-798 §3).
func TestResolveStaticAWSSecret(t *testing.T) {
	svc, st := newResolveFixture(t)
	ctx := context.Background()
	sec := createAWSSecret(t, svc, "r2", apigen.SecretAWSValue{AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeStatic})
	keyID := awsBox(t, svc, st, sec)

	scope := today()
	res, err := svc.ResolveSandboxSecret(ctx, "pool-1", "sb-1", keyID, "acct.r2.cloudflarestorage.com", &scope)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != model.SecretRequestStatusApproved || res.SigV4 == nil || res.Value != nil {
		t.Fatalf("resolution = %+v", res)
	}
	if res.SigV4.AccessKeyID != sourceKeyID || res.SigV4.SessionToken != "" || !bytes.Equal(res.SigV4.SigningKey, sigv4.DeriveKey(sourceSecret, scope)) {
		t.Fatalf("sigv4 = %+v", res.SigV4)
	}
	if res.ExpiresAt == nil || res.ExpiresAt.After(time.Now().UTC().Truncate(24*time.Hour).Add(24*time.Hour)) {
		t.Fatalf("held until %v, past the scope's day", res.ExpiresAt)
	}

	if res, err := svc.ResolveSandboxSecret(ctx, "pool-1", "sb-1", keyID, "acct.r2.cloudflarestorage.com", nil); err != nil || res.Status != model.SecretRequestStatusDenied {
		t.Fatalf("a swap of an aws sentinel = %+v, %v; want denied", res, err)
	}
	future := scope
	future.Date = time.Now().UTC().Add(72 * time.Hour).Format(sigv4.DateFormat)
	if res, err := svc.ResolveSandboxSecret(ctx, "pool-1", "sb-1", keyID, "acct.r2.cloudflarestorage.com", &future); err != nil || res.Status != model.SecretRequestStatusDenied {
		t.Fatalf("a key for another day = %+v, %v; want denied", res, err)
	}
}

// An assume-role secret mints a session per box, signed by the server with
// the source key, named for the box and tagged with it, and hands out the
// session's key ID and token with the key derived from the session's secret.
// A second resolve reuses the session.
func TestResolveAssumeRoleAWSSecret(t *testing.T) {
	var calls atomic.Int32
	var problem atomic.Value
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		signed, ok, err := sigv4.Parse(r)
		if err != nil || !ok || signed.AccessKeyID != sourceKeyID || signed.Scope.Service != "sts" || signed.Scope.Region != "us-west-2" {
			problem.Store("unsigned or wrong scope")
		} else if _, err := sigv4.Verify(r, signed, sourceSecret, sigv4.PayloadHash(body)); err != nil {
			problem.Store("signature: " + err.Error())
		}
		form, _ := url.ParseQuery(string(body))
		if form.Get("RoleSessionName") != "sb-1" || form.Get("SourceIdentity") != "sb-1" || form.Get("Tags.member.1.Value") != "sb-1" ||
			form.Get("RoleArn") != "arn:aws:iam::123456789012:role/discobox" || form.Get("ExternalId") != "ext" || form.Get("DurationSeconds") != "900" {
			problem.Store("form: " + string(body))
		}
		_, _ = io.WriteString(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials>
<AccessKeyId>ASIASESSIONSESSION00</AccessKeyId><SecretAccessKey>sessionSecret</SecretAccessKey>
<SessionToken>session-token</SessionToken><Expiration>`+time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339)+`</Expiration>
</Credentials></AssumeRoleResult></AssumeRoleResponse>`)
	}))
	defer sts.Close()
	defer resourcesecrets.SetSTSEndpoint(func(string) string { return sts.URL + "/" })()

	svc, st := newResolveFixture(t)
	ctx := context.Background()
	sec := createAWSSecret(t, svc, "aws", apigen.SecretAWSValue{
		AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeAssumeRole,
		RoleArn: apigen.NewOptString("arn:aws:iam::123456789012:role/discobox"), ExternalId: apigen.NewOptString("ext"),
		DurationSeconds: apigen.NewOptInt64(900), StsRegion: apigen.NewOptString("us-west-2"),
	})
	keyID := awsBox(t, svc, st, sec)
	if !sigv4.Session(keyID) {
		t.Fatalf("sentinel %q is not a session's", keyID)
	}
	scope := today()
	for range 2 {
		res, err := svc.ResolveSandboxSecret(ctx, "pool-1", "sb-1", keyID, "s3.us-east-1.amazonaws.com", &scope)
		if err != nil {
			t.Fatal(err)
		}
		if res.SigV4 == nil || res.SigV4.AccessKeyID != "ASIASESSIONSESSION00" || res.SigV4.SessionToken != "session-token" ||
			!bytes.Equal(res.SigV4.SigningKey, sigv4.DeriveKey("sessionSecret", scope)) {
			t.Fatalf("resolution = %+v", res.SigV4)
		}
		if res.ExpiresAt == nil || res.ExpiresAt.After(time.Now().Add(16*time.Minute)) {
			t.Fatalf("held until %v, past the session", res.ExpiresAt)
		}
	}
	if p, _ := problem.Load().(string); p != "" {
		t.Fatalf("STS saw: %s", p)
	}
	if calls.Load() != 1 {
		t.Fatalf("STS was asked %d times, want once", calls.Load())
	}
}

func TestAssumeRoleRefusedIsDenied(t *testing.T) {
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized to perform sts:TagSession</Message></Error></ErrorResponse>`)
	}))
	defer sts.Close()
	defer resourcesecrets.SetSTSEndpoint(func(string) string { return sts.URL + "/" })()

	svc, st := newResolveFixture(t)
	sec := createAWSSecret(t, svc, "aws", apigen.SecretAWSValue{
		AccessKeyId: sourceKeyID, SecretAccessKey: sourceSecret, Mode: apigen.SecretAWSValueModeAssumeRole,
		RoleArn: apigen.NewOptString("arn:aws:iam::123456789012:role/discobox"),
	})
	keyID := awsBox(t, svc, st, sec)
	scope := today()
	res, err := svc.ResolveSandboxSecret(context.Background(), "pool-1", "sb-1", keyID, "iam.amazonaws.com", &scope)
	if err != nil || res.Status != model.SecretRequestStatusDenied {
		t.Fatalf("= %+v, %v; want denied", res, err)
	}
}

// The proxy verifies a sandbox's signature with pkg/sigv4, so pkg/sigv4 has
// to read what the AWS SDK signs, S3's single path encoding included.
func TestSDKSignaturesVerify(t *testing.T) {
	signer := v4.NewSigner()
	creds := aws.Credentials{AccessKeyID: "AKIASENTINEL", SecretAccessKey: sigv4.SecretKeySentinel("AKIASENTINEL"), SessionToken: "tok"}
	for _, tc := range []struct {
		service, url, body string
		s3                 bool
	}{
		{service: "iam", url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08"},
		{service: "dynamodb", url: "https://dynamodb.us-east-1.amazonaws.com/", body: `{"TableName":"t"}`},
		{service: "lambda", url: "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A1%3Afunction%3Af/invocations", body: "{}"},
		{service: "s3", url: "https://bucket.s3.us-east-1.amazonaws.com/a%20key/with%2Bplus~and=equals?list-type=2&prefix=a%20b", s3: true},
	} {
		t.Run(tc.service, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, tc.url, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-amz-json-1.0")
			sum := sha256.Sum256([]byte(tc.body))
			hash := hex.EncodeToString(sum[:])
			if tc.s3 {
				req.Header.Set("X-Amz-Content-Sha256", hash)
			}
			if err := signer.SignHTTP(context.Background(), creds, req, hash, tc.service, "us-east-1", time.Now(), func(o *v4.SignerOptions) {
				o.DisableURIPathEscaping = tc.s3
			}); err != nil {
				t.Fatal(err)
			}
			signed, ok, err := sigv4.Parse(req)
			if err != nil || !ok {
				t.Fatalf("Parse: %v %v", ok, err)
			}
			encoding, err := sigv4.Verify(req, signed, creds.SecretAccessKey, hash)
			if err != nil {
				t.Fatalf("the SDK's signature does not verify: %v", err)
			}
			if tc.s3 && encoding != sigv4.EncodeOnce {
				t.Fatalf("S3 verified with %v", encoding)
			}
		})
	}
}
