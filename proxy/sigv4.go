package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/discobox-ai/discobox/pkg/sigv4"
	"github.com/discobox-ai/discobox/proxy/internal/secrets"
)

// sigv4BodyLimit is the most of a body the proxy hashes to sign a request
// that does not name its own payload hash (ADR 26-12-04-798 §5.1). Non-S3
// AWS request bodies are small; an upload goes through S3, which names its
// hash and streams.
const sigv4BodyLimit = 16 << 20

// sigv4Clock is the proxy's clock for the requests it signs: a sandbox whose
// clock is off is corrected, not refused.
var sigv4Clock = time.Now

// signsAWS reports whether req is signed with one of the access key ID
// sentinels matched in it, and so is re-signed rather than swapped. A
// request whose SigV4 signature cannot be read, but that carries a sentinel,
// is refused rather than swapped into a signature nothing can check.
func (h *httpProxy) signsAWS(req *http.Request, matched []string) (*sigv4.Signed, error) {
	signed, ok, err := sigv4.Parse(req)
	if !ok || len(matched) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !slices.Contains(matched, signed.AccessKeyID) {
		return nil, nil
	}
	return signed, nil
}

// resignAWS signs again a request the sandbox signed with an aws binding's
// sentinels (ADR 26-12-04-798 §5): it verifies the sandbox's signature with
// the secret key sentinel, resolves a key for the scope, and signs exactly
// what the sandbox signed. It runs after the request is authorized against
// the binding's routes, so a refused request resolves nothing. A request it
// cannot sign is answered here and never sent.
func (h *httpProxy) resignAWS(req *http.Request, meta *requestMeta, client clientIdentity, preURL string, preSwapHeader http.Header, signed *sigv4.Signed, matched []string, body secrets.BodyUses) *http.Response {
	ctx, span := proxyTracer().Start(meta.ctx, "proxy.sigv4")
	defer span.End()
	refuse := func(status int, reason string) *http.Response {
		span.SetAttributes(attribute.String("proxy.sigv4.refused", reason))
		return h.refuseSigV4(req, meta, client, preURL, preSwapHeader, status, reason)
	}
	keyID := signed.AccessKeyID
	if len(matched) > 1 || !body.Empty() {
		return refuse(http.StatusForbidden, "a signed request carries another credential beside its access key ID")
	}
	if meta.gateway != nil {
		return refuse(http.StatusForbidden, "gateway would change a signed request")
	}
	host := strings.ToLower(stripPort(req.Host))
	if reason := scopeMisfitsHost(host, signed.Scope); reason != "" {
		return refuse(http.StatusForbidden, reason)
	}
	if reason := sessionTokenMisfits(req, signed, keyID); reason != "" {
		return refuse(http.StatusForbidden, reason)
	}
	hashes, status, reason := payloadHashes(req, signed)
	if reason != "" {
		return refuse(status, reason)
	}
	var (
		encoding    sigv4.Encoding
		payloadHash string
		err         error
	)
	for _, payloadHash = range hashes {
		if encoding, err = sigv4.Verify(req, signed, sigv4.SecretKeySentinel(keyID), payloadHash); err == nil {
			break
		}
	}
	if err != nil {
		return refuse(http.StatusForbidden, err.Error())
	}

	now := sigv4Clock().UTC()
	scope := sigv4.Scope{Date: now.Format(sigv4.DateFormat), Region: signed.Scope.Region, Service: signed.Scope.Service}
	resolved, err := h.swapper.ResolveSigV4(ctx, client.ID, keyID, host, scope)
	switch {
	case errors.Is(err, secrets.ErrDenied):
		return refuse(http.StatusForbidden, "the credential was denied")
	case errors.Is(err, secrets.ErrNotSigning):
		return refuse(http.StatusForbidden, err.Error())
	case err != nil:
		return h.refuseUnresolved(req, meta, client, preURL, []string{err.Error()})
	}
	creds := sigv4.Credentials{
		AccessKeyID:  resolved.Credentials.AccessKeyID,
		SessionToken: resolved.Credentials.SessionToken,
		Key:          resolved.Credentials.Key,
		Scope:        scope,
	}
	if err := sigv4.Resign(req, signed, encoding, payloadHash, creds, now); err != nil {
		req.Header = preSwapHeader.Clone()
		return refuse(http.StatusForbidden, err.Error())
	}

	meta.swappedHeaders = []string{sigv4.HeaderAuthorization, sigv4.HeaderDate, sigv4.HeaderSecurityToken}
	if resolved.SecretID != "" {
		meta.swappedSecretIDs = []string{resolved.SecretID}
	}
	meta.swappedSentinels = []string{keyID}
	if resolved.Generation != "" {
		meta.generations = map[string]string{keyID: resolved.Generation}
	}
	// AWS refuses a dead credential with a 400 or 403 and a code, never the
	// 401 the swap's retry and reports read, and a re-signed request cannot
	// be rebuilt from the headers the sandbox sent.
	meta.reportSentinels = nil
	meta.refusing = nil
	meta.retryable = false
	meta.preSwapHeader = preSwapHeader
	if creds.SessionToken != "" {
		meta.echoes = append(meta.echoes, []byte(creds.SessionToken), []byte(url.QueryEscape(creds.SessionToken)))
	}
	// What AWS answers a signed request is the credential's: a session it
	// mints, a presigned URL, a bucket's contents. None of it is cached,
	// and none of its headers kept unredacted.
	meta.exchange = true
	if signed.Presigned {
		meta.auditURL = preURL
	}
	span.SetAttributes(
		attribute.String("proxy.sigv4.region", scope.Region),
		attribute.String("proxy.sigv4.service", scope.Service),
		attribute.Bool("proxy.sigv4.presigned", signed.Presigned),
	)
	return nil
}

// refuseSigV4 answers a signed request the proxy will not sign again,
// recorded once as blocked, and never sends it.
func (h *httpProxy) refuseSigV4(req *http.Request, meta *requestMeta, client clientIdentity, preURL string, preSwapHeader http.Header, status int, reason string) *http.Response {
	meta.answered = true
	meta.span.SetAttributes(attribute.Bool("proxy.blocked", true), attribute.Int("http.response.status_code", status))
	h.recordRefusal(req, meta, client, refusalRecord{
		url:    preURL,
		header: preSwapHeader,
		reason: "sigv4: " + reason,
		status: status,
	})
	return refusalResponse(req, status, "blocked by proxy: sigv4: "+reason)
}

// payloadHashes is what the sandbox may have signed as the payload hash,
// most likely first: the hash it named (S3), else the body's, read and put
// back. A presigned request that names none signed either S3's unsigned
// payload or the body. An answer with a reason refuses the request.
func payloadHashes(req *http.Request, signed *sigv4.Signed) ([]string, int, string) {
	declared, ok, err := sigv4.DeclaredPayloadHash(req)
	if err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	if ok {
		return []string{declared}, 0, ""
	}
	hash, status, reason := hashBody(req)
	if reason != "" {
		return nil, status, reason
	}
	if signed.Presigned {
		return []string{sigv4.UnsignedPayload, hash}, 0, ""
	}
	return []string{hash}, 0, ""
}

// hashBody hashes req's body and puts it back to be sent.
func hashBody(req *http.Request) (string, int, string) {
	if req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0 {
		return sigv4.EmptyPayloadHash, 0, ""
	}
	if req.ContentLength < 0 || req.ContentLength > sigv4BodyLimit {
		return "", http.StatusRequestEntityTooLarge, "body too large to sign"
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, sigv4BodyLimit+1))
	_ = req.Body.Close()
	if err != nil {
		return "", http.StatusBadRequest, "body unreadable: " + err.Error()
	}
	if int64(len(body)) != req.ContentLength {
		return "", http.StatusBadRequest, "body is not its declared length"
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	return sigv4.PayloadHash(body), 0, ""
}

// sessionTokenMisfits refuses a session token that is not the sentinel's:
// the proxy replaces only the token it delivered.
func sessionTokenMisfits(req *http.Request, signed *sigv4.Signed, keyID string) string {
	token := req.Header.Get(sigv4.HeaderSecurityToken)
	if signed.Presigned {
		token = req.URL.Query().Get(sigv4.QuerySecurityToken)
	}
	switch {
	case sigv4.Session(keyID) && token != sigv4.SessionTokenSentinel(keyID):
		return "session token is not the one delivered with the access key ID"
	case !sigv4.Session(keyID) && token != "":
		return "a long-lived key sent a session token"
	}
	return ""
}

// regionLabel is a label shaped like an AWS region: us-east-1,
// ap-southeast-2, us-gov-west-1, cn-north-1.
var regionLabel = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)

// scopeMisfitsHost refuses a request signed for a region that its AWS host
// does not serve (ADR 26-12-04-798 §7): a key is asked for only for the
// region the request goes to. A host outside amazonaws.com (an
// S3-compatible store) names no region, and is held to its routes alone.
func scopeMisfitsHost(host string, scope sigv4.Scope) string {
	if !strings.HasSuffix(host, ".amazonaws.com") && !strings.HasSuffix(host, ".amazonaws.com.cn") {
		return ""
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if regionLabel.MatchString(label) {
			if label != scope.Region {
				return fmt.Sprintf("scope does not match host: signed for %s, sent to %s", scope.Region, host)
			}
			return ""
		}
		// s3-us-west-2.amazonaws.com and its kin spell the region in the
		// service's label.
		if _, region, ok := strings.Cut(label, "s3-"); ok && regionLabel.MatchString(region) {
			if region != scope.Region {
				return fmt.Sprintf("scope does not match host: signed for %s, sent to %s", scope.Region, host)
			}
			return ""
		}
	}
	return ""
}

func stripPort(host string) string {
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}

// leaksSecretKey reports whether req carries one of clientID's secret access
// key sentinels in a header or its URL.
func (h *httpProxy) leaksSecretKey(req *http.Request, clientID string) bool {
	texts := make([]string, 0, len(req.Header)+2)
	for _, values := range req.Header {
		texts = append(texts, values...)
	}
	if req.URL != nil {
		texts = append(texts, req.URL.RawQuery)
		if unescaped, err := url.QueryUnescape(req.URL.RawQuery); err == nil {
			texts = append(texts, unescaped)
		}
	}
	return h.swapper.LeakedSecretKeySentinel(clientID, texts...)
}
