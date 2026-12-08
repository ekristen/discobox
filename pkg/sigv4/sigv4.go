// Package sigv4 reads, checks and makes AWS Signature Version 4 signatures
// (ADR 26-12-04-798): the pool proxy verifies what a sandbox signed with its
// sentinels and signs the same request again with a key the control plane
// derived, and the control plane signs its own STS calls.
//
// It is written here rather than taken from an SDK's signer because the proxy
// must reproduce the sandbox's canonical request — its SignedHeaders, its
// path's encoding, its payload hash — where an SDK signer chooses its own.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// Algorithm is the one algorithm this package reads and writes. SigV4a
	// (AWS4-ECDSA-P256-SHA256) is not one of them (ADR 26-12-04-798 §8).
	Algorithm = "AWS4-HMAC-SHA256"
	// UnsignedPayload is the payload hash S3 accepts in place of a hash.
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	// EmptyPayloadHash is the SHA-256 of an empty body, hex.
	EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	// TimeFormat is X-Amz-Date's layout.
	TimeFormat = "20060102T150405Z"
	// DateFormat is a credential scope's date layout.
	DateFormat = "20060102"

	terminator = "aws4_request"

	HeaderAuthorization = "Authorization"
	HeaderDate          = "X-Amz-Date"
	HeaderSecurityToken = "X-Amz-Security-Token" //nolint:gosec // G101: a header name, not a credential.
	HeaderContentSHA256 = "X-Amz-Content-Sha256"

	QueryAlgorithm     = "X-Amz-Algorithm"
	QueryCredential    = "X-Amz-Credential" //nolint:gosec // G101: a query parameter's name, not a credential.
	QueryDate          = "X-Amz-Date"
	QuerySignedHeaders = "X-Amz-SignedHeaders"
	QuerySignature     = "X-Amz-Signature"
	QuerySecurityToken = "X-Amz-Security-Token" //nolint:gosec // G101: a query parameter's name, not a credential.
)

// streamingPrefix starts every payload hash that signs an aws-chunked body
// chunk by chunk, which this package does not re-sign (ADR 26-12-04-798 §5.1).
// STREAMING-UNSIGNED-PAYLOAD-TRAILER is not one: its chunks are unsigned.
const streamingPrefix = "STREAMING-AWS4-"

// ErrSignedStreaming is a request whose body is signed chunk by chunk.
var ErrSignedStreaming = errors.New("signed streaming not supported")

// Scope is a credential scope: the day, region and service a signing key
// signs for, and nothing else.
type Scope struct {
	Date    string
	Region  string
	Service string
}

// String is the scope as a credential spells it after the access key ID.
func (s Scope) String() string {
	return s.Date + "/" + s.Region + "/" + s.Service + "/" + terminator
}

// Valid reports whether every part of the scope is present and the date is
// a date.
func (s Scope) Valid() bool {
	if s.Region == "" || s.Service == "" {
		return false
	}
	_, err := time.Parse(DateFormat, s.Date)
	return err == nil
}

// DeriveKey is the signing key for scope: the chain of HMACs that narrows a
// secret access key to one day, region and service. It cannot be turned back
// into the secret, nor into a key for another scope.
func DeriveKey(secretAccessKey string, scope Scope) []byte {
	key := hmacSHA256([]byte("AWS4"+secretAccessKey), scope.Date)
	key = hmacSHA256(key, scope.Region)
	key = hmacSHA256(key, scope.Service)
	return hmacSHA256(key, terminator)
}

// Signed is what a SigV4-signed request says about its own signature, in
// its Authorization header or, presigned, in its query.
type Signed struct {
	// Presigned is a signature carried in the query.
	Presigned   bool
	AccessKeyID string
	Scope       Scope
	// SignedHeaders are the lowercased header names the signature covers, in
	// the order the request named them.
	SignedHeaders []string
	Signature     string
	// Date is the request's X-Amz-Date, the time its signature was made.
	Date string
}

// Parse reads req's SigV4 signature. It answers false when req carries none,
// and an error when it carries one this package cannot read.
func Parse(req *http.Request) (*Signed, bool, error) {
	if auth := req.Header.Get(HeaderAuthorization); auth != "" {
		algorithm, rest, _ := strings.Cut(strings.TrimSpace(auth), " ")
		if algorithm != Algorithm {
			return nil, false, nil
		}
		signed, err := parseAuthorization(rest)
		if err != nil {
			return nil, true, err
		}
		signed.Date = req.Header.Get(HeaderDate)
		if signed.Date == "" {
			return nil, true, errors.New("no X-Amz-Date")
		}
		return signed, true, nil
	}
	if req.URL == nil {
		return nil, false, nil
	}
	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		//nolint:nilerr // A query this package cannot read carries no presigned signature it reads; the request is judged as unsigned.
		return nil, false, nil
	}
	if query.Get(QueryAlgorithm) != Algorithm {
		return nil, false, nil
	}
	signed := &Signed{Presigned: true, Signature: query.Get(QuerySignature), Date: query.Get(QueryDate)}
	if signed.AccessKeyID, signed.Scope, err = parseCredential(query.Get(QueryCredential)); err != nil {
		return nil, true, err
	}
	signed.SignedHeaders = strings.Split(query.Get(QuerySignedHeaders), ";")
	if signed.Signature == "" || signed.Date == "" || query.Get(QuerySignedHeaders) == "" {
		return nil, true, errors.New("presigned query is missing a part")
	}
	return signed, true, nil
}

// parseAuthorization reads the Credential, SignedHeaders and Signature of an
// Authorization header after its algorithm.
func parseAuthorization(rest string) (*Signed, error) {
	signed := &Signed{}
	var credential, signedHeaders string
	for _, part := range strings.Split(rest, ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return nil, fmt.Errorf("authorization part %q has no value", part)
		}
		switch name {
		case "Credential":
			credential = value
		case "SignedHeaders":
			signedHeaders = value
		case "Signature":
			signed.Signature = value
		default:
			return nil, fmt.Errorf("authorization has an unknown part %q", name)
		}
	}
	if credential == "" || signedHeaders == "" || signed.Signature == "" {
		return nil, errors.New("authorization is missing a part")
	}
	var err error
	if signed.AccessKeyID, signed.Scope, err = parseCredential(credential); err != nil {
		return nil, err
	}
	signed.SignedHeaders = strings.Split(signedHeaders, ";")
	return signed, nil
}

func parseCredential(credential string) (string, Scope, error) {
	parts := strings.Split(credential, "/")
	if len(parts) != 5 || parts[4] != terminator || parts[0] == "" {
		return "", Scope{}, fmt.Errorf("credential %q is not KEY/DATE/REGION/SERVICE/aws4_request", credential)
	}
	scope := Scope{Date: parts[1], Region: parts[2], Service: parts[3]}
	if !scope.Valid() {
		return "", Scope{}, fmt.Errorf("credential scope %q is not valid", scope)
	}
	return parts[0], scope, nil
}

// Encoding is how a canonical request spells its path: every service but S3
// encodes the request's escaped path again, and S3 does not.
type Encoding int

const (
	// EncodeTwice escapes the escaped path once more.
	EncodeTwice Encoding = iota
	// EncodeOnce uses the escaped path as it is, as S3 does.
	EncodeOnce
)

// Canonical is a request reduced to what SigV4 signs.
type Canonical struct {
	Method        string
	Path          string
	Query         string
	Headers       string
	SignedHeaders string
	PayloadHash   string
}

// String is the canonical request.
func (c Canonical) String() string {
	return strings.Join([]string{c.Method, c.Path, c.Query, c.Headers, c.SignedHeaders, c.PayloadHash}, "\n")
}

// Canonicalize reduces req to what a signature over signedHeaders covers,
// with its path spelled per encoding. A presigned request's own signature
// is left out of its query.
func Canonicalize(req *http.Request, signedHeaders []string, payloadHash string, encoding Encoding, presigned bool) (Canonical, error) {
	query, err := canonicalQuery(req.URL.RawQuery, presigned)
	if err != nil {
		return Canonical{}, err
	}
	headers, err := canonicalHeaders(req, signedHeaders)
	if err != nil {
		return Canonical{}, err
	}
	return Canonical{
		Method:        req.Method,
		Path:          canonicalPath(req.URL, encoding),
		Query:         query,
		Headers:       headers,
		SignedHeaders: strings.Join(signedHeaders, ";"),
		PayloadHash:   payloadHash,
	}, nil
}

func canonicalPath(u *url.URL, encoding Encoding) string {
	path := u.EscapedPath()
	if u.Opaque != "" {
		path = u.Opaque
	}
	if path == "" {
		return "/"
	}
	if encoding == EncodeOnce {
		return path
	}
	return escape(path, false)
}

func canonicalQuery(raw string, presigned bool) (string, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", fmt.Errorf("query is not readable: %w", err)
	}
	if presigned {
		values.Del(QuerySignature)
	}
	return EncodeQuery(values), nil
}

// EncodeQuery spells values the way a canonical request does: keys sorted,
// each key's values sorted, every byte but the unreserved ones escaped, and a
// space as %20. A request built with it sends the query it signs.
func EncodeQuery(values url.Values) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, key := range keys {
		vals := slices.Clone(values[key])
		slices.Sort(vals)
		for _, value := range vals {
			if b.Len() > 0 {
				b.WriteByte('&')
			}
			b.WriteString(escape(key, true))
			b.WriteByte('=')
			b.WriteString(escape(value, true))
		}
	}
	return b.String()
}

func canonicalHeaders(req *http.Request, signedHeaders []string) (string, error) {
	if len(signedHeaders) == 0 {
		return "", errors.New("no signed headers")
	}
	var b strings.Builder
	for i, name := range signedHeaders {
		if name == "" || name != strings.ToLower(name) {
			return "", fmt.Errorf("signed header %q is not lowercase", name)
		}
		if i > 0 && signedHeaders[i-1] >= name {
			return "", errors.New("signed headers are not sorted")
		}
		values, ok := headerValues(req, name)
		if !ok {
			return "", fmt.Errorf("signed header %q is not in the request", name)
		}
		b.WriteString(name)
		b.WriteByte(':')
		for j, value := range values {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strings.Join(strings.Fields(value), " "))
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// headerValues is a signed header's values as the request was sent: Go keeps
// the host and the content length out of Header.
func headerValues(req *http.Request, name string) ([]string, bool) {
	switch name {
	case "host":
		host := req.Host
		if host == "" && req.URL != nil {
			host = req.URL.Host
		}
		return []string{stripDefaultPort(host, req.URL)}, host != ""
	case "content-length":
		if req.ContentLength < 0 {
			return nil, false
		}
		if values, ok := req.Header[http.CanonicalHeaderKey(name)]; ok {
			return values, true
		}
		return []string{strconv.FormatInt(req.ContentLength, 10)}, true
	}
	values, ok := req.Header[http.CanonicalHeaderKey(name)]
	return values, ok
}

func stripDefaultPort(host string, u *url.URL) string {
	scheme := "https"
	if u != nil && u.Scheme != "" {
		scheme = u.Scheme
	}
	if (scheme == "https" && strings.HasSuffix(host, ":443")) || (scheme == "http" && strings.HasSuffix(host, ":80")) {
		return host[:strings.LastIndexByte(host, ':')]
	}
	return host
}

// StringToSign is what a signing key signs for a canonical request made at
// date.
func StringToSign(date string, scope Scope, canonical Canonical) string {
	sum := sha256.Sum256([]byte(canonical.String()))
	return Algorithm + "\n" + date + "\n" + scope.String() + "\n" + hex.EncodeToString(sum[:])
}

// Signature is key's signature over stringToSign, hex.
func Signature(key []byte, stringToSign string) string {
	return hex.EncodeToString(hmacSHA256(key, stringToSign))
}

// Equal compares two hex signatures in constant time.
func Equal(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

// Authorization is the header value that carries a signature.
func Authorization(accessKeyID string, scope Scope, signedHeaders []string, signature string) string {
	return Algorithm + " Credential=" + accessKeyID + "/" + scope.String() +
		", SignedHeaders=" + strings.Join(signedHeaders, ";") + ", Signature=" + signature
}

// PayloadHash is the hex SHA-256 of body.
func PayloadHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// DeclaredPayloadHash is the payload hash req names for itself in
// X-Amz-Content-Sha256 (S3 and the APIs that copy it), or, presigned, in its
// query. False is none named, and the body is hashed. A body signed chunk by
// chunk is ErrSignedStreaming.
func DeclaredPayloadHash(req *http.Request) (string, bool, error) {
	hash := req.Header.Get(HeaderContentSHA256)
	if hash == "" && req.URL != nil {
		hash = req.URL.Query().Get(HeaderContentSHA256)
	}
	if hash == "" {
		return "", false, nil
	}
	if strings.HasPrefix(hash, streamingPrefix) {
		return "", true, ErrSignedStreaming
	}
	return hash, true, nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

// escape is SigV4's URI encoding: every byte but A-Z, a-z, 0-9, '-', '.', '_'
// and '~' as %XX with uppercase hex, and '/' kept unless it is a query part.
func escape(s string, query bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if unreserved(c) || (c == '/' && !query) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&15])
	}
	return b.String()
}

func unreserved(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}
