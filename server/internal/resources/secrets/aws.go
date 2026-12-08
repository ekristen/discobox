package secrets

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	apigen "github.com/discobox-ai/discobox/api/gen"
	"github.com/discobox-ai/discobox/pkg/sigv4"
	"github.com/discobox-ai/discobox/server/internal/apperrors"
	"github.com/discobox-ai/discobox/server/internal/model"
)

// An aws secret (ADR 26-12-04-798) holds a source key that never leaves the
// server. A pool resolving one of its sentinels names a scope, and is
// answered with a key derived for that day, region and service: the source
// key's own for static, or a session's the server assumed for the discobox.

const (
	// awsDefaultDuration is a session's lifetime when the secret names none.
	awsDefaultDuration = time.Hour
	awsMinDuration     = 15 * time.Minute
	awsMaxDuration     = time.Hour
	awsDefaultSTS      = "us-east-1"
	// awsSessionSkew is how near its expiry a session is minted again, so a
	// key handed out is never one that dies before the pool's hold on it.
	awsSessionSkew = 5 * time.Minute
	// awsScopeSkew is how far from the server's own day a scope may be: a
	// pool asks for today, and a key for any other day is refused.
	awsScopeSkew = 24 * time.Hour
)

// awsRegionPattern is what a region in a secret may be spelled as.
var awsRegionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)

// awsRoleARNPattern is an IAM role ARN, in any partition.
var awsRoleARNPattern = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$`)

// checkAWSValue holds an aws secret to what it needs to sign: a source key,
// a mode, and for assume-role a role and a sound session.
func checkAWSValue(secretType string, val apigen.SecretValue) error {
	aws, set := val.AWS.Get()
	switch {
	case secretType != model.SecretTypeAWS && set:
		return apperrors.NewStatusError(http.StatusBadRequest, "only an aws secret holds aws credentials")
	case secretType != model.SecretTypeAWS:
		return nil
	case !set:
		return apperrors.NewStatusError(http.StatusBadRequest, "an aws secret needs its aws credentials: an access key ID, a secret access key, and a mode")
	case val.Token.Or("") != "" || val.RefreshToken.Or("") != "":
		return apperrors.NewStatusError(http.StatusBadRequest, "an aws secret holds no token: it signs, and nothing is swapped")
	}
	value := awsValueFrom(aws)
	if value.AccessKeyID == "" || value.SecretAccessKey == "" {
		return apperrors.NewStatusError(http.StatusBadRequest, "an aws secret needs an access key ID and a secret access key")
	}
	switch value.Mode {
	case model.AWSModeStatic:
		if value.RoleARN != "" || value.ExternalID != "" || value.SessionPolicy != "" || value.DurationSeconds != 0 {
			return apperrors.NewStatusError(http.StatusBadRequest, "a static aws secret signs with its key and assumes no role")
		}
	case model.AWSModeAssumeRole:
		if !awsRoleARNPattern.MatchString(value.RoleARN) {
			return apperrors.NewStatusError(http.StatusBadRequest, "an assume-role aws secret needs the ARN of the role it assumes (arn:aws:iam::ACCOUNT:role/NAME)")
		}
		if d := time.Duration(value.DurationSeconds) * time.Second; d != 0 && (d < awsMinDuration || d > awsMaxDuration) {
			return apperrors.NewStatusError(http.StatusBadRequest, "a session lasts 900 to 3600 seconds")
		}
		if value.STSRegion != "" && !awsRegionPattern.MatchString(value.STSRegion) {
			return apperrors.NewStatusError(http.StatusBadRequest, fmt.Sprintf("%q is not an AWS region", value.STSRegion))
		}
	default:
		return apperrors.NewStatusError(http.StatusBadRequest, "an aws secret's mode is assume-role or static")
	}
	return nil
}

func awsValueFrom(aws apigen.SecretAWSValue) *model.SecretAWSValue {
	return &model.SecretAWSValue{
		AccessKeyID:     strings.TrimSpace(aws.AccessKeyId),
		SecretAccessKey: strings.TrimSpace(aws.SecretAccessKey),
		Mode:            string(aws.Mode),
		RoleARN:         strings.TrimSpace(aws.RoleArn.Or("")),
		ExternalID:      aws.ExternalId.Or(""),
		SessionPolicy:   strings.TrimSpace(aws.SessionPolicy.Or("")),
		DurationSeconds: aws.DurationSeconds.Or(0),
		STSRegion:       strings.TrimSpace(aws.StsRegion.Or("")),
	}
}

// awsFormat is the template an aws secret's access key ID sentinel is minted
// from: a session's key IDs start ASIA, a long-lived key's AKIA, and the
// proxy and the delivery read which by the prefix.
func awsFormat(mode string) string {
	if mode == model.AWSModeAssumeRole {
		return sigv4.SessionKeyFormat
	}
	return sigv4.StaticKeyFormat
}

// describeAWS fills in what an aws credential is, never the secret access
// key, as describeOAuth does for OAuth.
func (s *Service) describeAWS(ctx context.Context, secret *model.Secret) {
	if secret == nil || secret.Type != model.SecretTypeAWS {
		return
	}
	value, err := s.store.OpenSecretValue(ctx, secret)
	if err != nil || value == nil || value.AWS == nil {
		return
	}
	aws := value.AWS
	summary := &model.SecretAWS{
		Mode:            aws.Mode,
		RoleARN:         aws.RoleARN,
		ExternalID:      aws.ExternalID != "",
		SessionPolicy:   aws.SessionPolicy != "",
		DurationSeconds: aws.DurationSeconds,
		STSRegion:       aws.STSRegion,
	}
	if n := len(aws.AccessKeyID); n >= 4 {
		summary.AccessKeyIDSuffix = aws.AccessKeyID[n-4:]
	}
	secret.AWS = summary
}

// checkAWSBinding holds a binding of an aws secret to its shape: its
// variable ends in ACCESS_KEY_ID, and the secret key and session token
// sentinels are delivered beside it (sigv4.DeliveredEnv). It is never raw:
// the value is a source key nothing in a discobox should hold.
func checkAWSBinding(binding *model.SecretBinding, secret *model.Secret) error {
	if secret.Type != model.SecretTypeAWS || !binding.Use {
		return nil
	}
	if binding.Raw != "" {
		return apperrors.NewStatusError(http.StatusBadRequest, "an aws secret is never handed over raw: the proxy signs with it")
	}
	if _, _, ok := sigv4.CompanionEnv(binding.EnvName); !ok {
		return apperrors.NewStatusError(http.StatusBadRequest, fmt.Sprintf(
			"an aws secret is delivered in a variable ending in %s, such as AWS_ACCESS_KEY_ID, with its secret key and session token beside it", sigv4.AccessKeyIDEnvSuffix))
	}
	return nil
}

// resolveAWS answers a pool's resolve of an aws sentinel for scope: the
// key ID and session token to sign with, and the key derived for the scope,
// held no longer than the session, the scope's day, or r.expiresAt.
func (s *Service) resolveAWS(ctx context.Context, r resolved, scope sigv4.Scope) (*model.SandboxSecretResolution, error) {
	if !scope.Valid() {
		return deniedResolution(), nil
	}
	now := time.Now().UTC()
	// Valid has parsed the date already.
	day, _ := time.Parse(sigv4.DateFormat, scope.Date)
	if day.Before(now.Add(-awsScopeSkew).Truncate(24*time.Hour)) || day.After(now.Add(awsScopeSkew)) {
		return deniedResolution(), nil
	}
	value, err := s.store.OpenSecretValue(ctx, r.secret)
	if err != nil {
		return nil, fmt.Errorf("decrypt secret: %w", err)
	}
	if value == nil || value.AWS == nil {
		return deniedResolution(), nil
	}
	creds := awsCredentials{accessKeyID: value.AWS.AccessKeyID, secretAccessKey: value.AWS.SecretAccessKey}
	if value.AWS.Mode == model.AWSModeAssumeRole {
		creds, err = s.awsSessionFor(ctx, r, value.AWS)
		var refused *stsRefusal
		if errors.As(err, &refused) {
			slog.WarnContext(ctx, "aws secret: STS refused a session", "secret", r.secret.ID, "sandbox", r.sandbox.ID, "code", refused.Code, "message", refused.Message)
			return deniedResolution(), nil
		}
		if err != nil {
			return nil, err
		}
	}
	expiresAt := day.Add(24 * time.Hour)
	if !creds.expiresAt.IsZero() && creds.expiresAt.Before(expiresAt) {
		expiresAt = creds.expiresAt
	}
	if r.expiresAt != nil && r.expiresAt.Before(expiresAt) {
		expiresAt = *r.expiresAt
	}
	return &model.SandboxSecretResolution{
		Status: model.SecretRequestStatusApproved,
		SigV4: &model.SigV4Grant{
			AccessKeyID:  creds.accessKeyID,
			SessionToken: creds.sessionToken,
			SigningKey:   sigv4.DeriveKey(creds.secretAccessKey, scope),
		},
		ExpiresAt:       &expiresAt,
		SecretID:        r.secret.ID,
		Revision:        r.secret.Revision,
		ValueGeneration: r.secret.ValueGeneration(),
	}, nil
}

// awsCredentials are what signs: a source key, or a session's.
type awsCredentials struct {
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	expiresAt       time.Time
}

// awsSessionKey is a session per secret value and discobox: a box's session
// names it to CloudTrail and carries its tags, so no two boxes share one,
// and a replaced value mints anew.
type awsSessionKey struct {
	secretID   string
	generation string
	sandboxID  string
}

// awsSessions holds minted sessions in memory only: a restart mints again,
// and two servers each minting is two valid sessions.
type awsSessions struct {
	mu       sync.Mutex
	sessions map[awsSessionKey]awsCredentials
	// minting collapses concurrent mints of one session.
	minting map[awsSessionKey]*sync.Mutex
}

func (s *Service) awsSessionFor(ctx context.Context, r resolved, value *model.SecretAWSValue) (awsCredentials, error) {
	key := awsSessionKey{secretID: r.secret.ID, generation: r.secret.ValueGeneration(), sandboxID: r.sandbox.ID}
	sessions := &s.awsSessions
	sessions.mu.Lock()
	if sessions.sessions == nil {
		sessions.sessions = map[awsSessionKey]awsCredentials{}
		sessions.minting = map[awsSessionKey]*sync.Mutex{}
	}
	lock := sessions.minting[key]
	if lock == nil {
		lock = &sync.Mutex{}
		sessions.minting[key] = lock
	}
	sessions.mu.Unlock()

	lock.Lock()
	defer lock.Unlock()
	sessions.mu.Lock()
	held, ok := sessions.sessions[key]
	sessions.mu.Unlock()
	if ok && time.Until(held.expiresAt) > awsSessionSkew {
		return held, nil
	}
	minted, err := s.assumeRole(ctx, value, r.sandbox, r.secret)
	if err != nil {
		return awsCredentials{}, err
	}
	sessions.mu.Lock()
	for k, c := range sessions.sessions {
		if time.Now().After(c.expiresAt) {
			delete(sessions.sessions, k)
			delete(sessions.minting, k)
		}
	}
	sessions.sessions[key] = minted
	sessions.mu.Unlock()
	return minted, nil
}

// stsEndpoint is where sessions are minted for a region: the regional STS
// endpoint, fixed in code, never a person's URL (ADR 26-11-12-957). Tests
// point it elsewhere.
var stsEndpoint = func(region string) string {
	return "https://sts." + region + ".amazonaws.com/"
}

// stsRefusal is STS answering that it will not mint: an answer about the
// credential, the role or its trust policy, which a retry does not change.
type stsRefusal struct {
	Code    string
	Message string
}

func (e *stsRefusal) Error() string { return "sts: " + e.Code + ": " + e.Message }

// awsSessionNameChars are what RoleSessionName and SourceIdentity may hold.
var awsSessionNameChars = regexp.MustCompile(`[^A-Za-z0-9+=,.@_-]`)

// awsTagValueChars are what a session tag's value may hold.
var awsTagValueChars = regexp.MustCompile(`[^A-Za-z0-9 +\-=._:/@]`)

// assumeRole mints a session for sandbox (ADR 26-12-04-798 §4): named for
// the box, its ID as the source identity, and the box and project as tags a
// role's policy can match the resources it makes against.
func (s *Service) assumeRole(ctx context.Context, value *model.SecretAWSValue, sandbox *model.Sandbox, secret *model.Secret) (awsCredentials, error) {
	region := value.STSRegion
	if region == "" {
		region = awsDefaultSTS
	}
	duration := time.Duration(value.DurationSeconds) * time.Second
	if duration == 0 {
		duration = awsDefaultDuration
	}
	form := url.Values{
		"Action":              {"AssumeRole"},
		"Version":             {"2011-06-15"},
		"RoleArn":             {value.RoleARN},
		"RoleSessionName":     {awsName(sandbox.Name, sandbox.ID, 64)},
		"DurationSeconds":     {strconv.FormatInt(int64(duration/time.Second), 10)},
		"SourceIdentity":      {awsName(sandbox.ID, sandbox.ID, 64)},
		"Tags.member.1.Key":   {"discobox-box"},
		"Tags.member.1.Value": {awsTagValue(sandbox.Name, sandbox.ID)},
		"Tags.member.2.Key":   {"discobox-project"},
		"Tags.member.2.Value": {awsTagValue(secret.ProjectID, secret.ProjectID)},
	}
	if value.ExternalID != "" {
		form.Set("ExternalId", value.ExternalID)
	}
	if value.SessionPolicy != "" {
		form.Set("Policy", value.SessionPolicy)
	}
	body := sigv4.EncodeQuery(form)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stsEndpoint(region), strings.NewReader(body))
	if err != nil {
		return awsCredentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if err := sigv4.Sign(req, value.AccessKeyID, value.SecretAccessKey, "", sigv4.Scope{Region: region, Service: "sts"},
		[]string{"content-type", "host"}, sigv4.PayloadHash([]byte(body)), sigv4.EncodeTwice, time.Now()); err != nil {
		return awsCredentials{}, err
	}
	resp, err := tokenHTTPClient.Do(req)
	if err != nil {
		return awsCredentials{}, fmt.Errorf("sts AssumeRole: %w", err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return awsCredentials{}, fmt.Errorf("sts AssumeRole: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Error struct {
				Code    string `xml:"Code"`
				Message string `xml:"Message"`
			} `xml:"Error"`
		}
		_ = xml.Unmarshal(answer, &refusal)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && refusal.Error.Code != "" && refusal.Error.Code != "Throttling" {
			return awsCredentials{}, &stsRefusal{Code: refusal.Error.Code, Message: refusal.Error.Message}
		}
		return awsCredentials{}, fmt.Errorf("sts AssumeRole: %d %s", resp.StatusCode, refusal.Error.Code)
	}
	var minted struct {
		Credentials struct {
			AccessKeyID     string    `xml:"AccessKeyId"`
			SecretAccessKey string    `xml:"SecretAccessKey"`
			SessionToken    string    `xml:"SessionToken"`
			Expiration      time.Time `xml:"Expiration"`
		} `xml:"AssumeRoleResult>Credentials"`
	}
	if err := xml.Unmarshal(answer, &minted); err != nil {
		return awsCredentials{}, fmt.Errorf("sts AssumeRole: unreadable answer: %w", err)
	}
	c := minted.Credentials
	if c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" || c.Expiration.IsZero() {
		return awsCredentials{}, errors.New("sts AssumeRole: the answer holds no session")
	}
	return awsCredentials{accessKeyID: c.AccessKeyID, secretAccessKey: c.SecretAccessKey, sessionToken: c.SessionToken, expiresAt: c.Expiration}, nil
}

// awsName spells name in what a session name may hold, at most n long, and
// at least two characters, falling back to fallback.
func awsName(name, fallback string, n int) string {
	out := awsSessionNameChars.ReplaceAllString(name, "-")
	if len(out) < 2 {
		out = awsSessionNameChars.ReplaceAllString(fallback, "-")
	}
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func awsTagValue(value, fallback string) string {
	out := awsTagValueChars.ReplaceAllString(value, "-")
	if out == "" {
		out = awsTagValueChars.ReplaceAllString(fallback, "-")
	}
	if len(out) > 256 {
		out = out[:256]
	}
	return out
}
