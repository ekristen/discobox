package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// An aws binding is delivered as three sentinels shaped like AWS credentials
// (ADR 26-12-04-798 §2), and only the access key ID is minted and stored: the
// other two are derived from it here, by the control plane that delivers them
// and by the proxy that checks a sandbox's signature with them. Sentinels are
// not secret, so deriving them gives nothing away.
const (
	// StaticKeyPrefix starts the access key ID sentinel of an aws secret that
	// signs with a long-lived key, as AWS's own IAM user keys start.
	StaticKeyPrefix = "AKIA"
	// SessionKeyPrefix starts the access key ID sentinel of an aws secret
	// that signs with a session it assumes, as AWS's temporary keys start.
	SessionKeyPrefix = "ASIA"

	// StaticKeyFormat and SessionKeyFormat are the access key ID sentinel's
	// templates (pkg/secretformat).
	StaticKeyFormat  = StaticKeyPrefix + "{base32:16}"
	SessionKeyFormat = SessionKeyPrefix + "{base32:16}"

	secretKeyLength    = 40
	sessionTokenLength = 356
)

// SecretKeySentinel is the secret access key sentinel delivered beside an
// access key ID sentinel: what the sandbox signs with.
func SecretKeySentinel(accessKeyIDSentinel string) string {
	return derive("discobox sigv4 secret access key sentinel", accessKeyIDSentinel, secretKeyLength)
}

// SessionTokenSentinel is the session token sentinel delivered beside a
// session's access key ID sentinel, which the proxy replaces with the
// session's token.
func SessionTokenSentinel(accessKeyIDSentinel string) string {
	return derive("discobox sigv4 session token sentinel", accessKeyIDSentinel, sessionTokenLength)
}

// Session reports whether an access key ID sentinel stands for a session,
// and so comes with a session token sentinel.
func Session(accessKeyIDSentinel string) bool {
	return strings.HasPrefix(accessKeyIDSentinel, SessionKeyPrefix)
}

// KeyIDSentinel reports whether s is shaped like an access key ID sentinel.
func KeyIDSentinel(s string) bool {
	return strings.HasPrefix(s, StaticKeyPrefix) || strings.HasPrefix(s, SessionKeyPrefix)
}

// derive expands label and seed into n base64 characters.
func derive(label, seed string, n int) string {
	var out strings.Builder
	for counter := byte(0); out.Len() < n; counter++ {
		mac := hmac.New(sha256.New, []byte(label))
		mac.Write([]byte{counter})
		mac.Write([]byte(seed))
		out.WriteString(base64.RawStdEncoding.EncodeToString(mac.Sum(nil)))
	}
	return out.String()[:n]
}

// CompanionEnv names the variables an aws binding's sentinels are delivered
// in beside envName, the access key ID's: AWS_ACCESS_KEY_ID brings
// AWS_SECRET_ACCESS_KEY and, for a session, AWS_SESSION_TOKEN, and a prefix
// carries over (R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY). False is a name not
// ending in ACCESS_KEY_ID, which an aws binding is never delivered in.
func CompanionEnv(envName string) (secretKey, sessionToken string, ok bool) {
	prefix, found := strings.CutSuffix(envName, AccessKeyIDEnvSuffix)
	if !found {
		return "", "", false
	}
	return prefix + "SECRET_ACCESS_KEY", prefix + "SESSION_TOKEN", true
}

// AccessKeyIDEnvSuffix ends every variable an aws binding delivers its
// access key ID in.
const AccessKeyIDEnvSuffix = "ACCESS_KEY_ID"

// DeliveredEnv is every variable an aws binding delivers, and the sentinel
// in each, from the access key ID sentinel in envName.
func DeliveredEnv(envName, accessKeyIDSentinel string) map[string]string {
	env := map[string]string{envName: accessKeyIDSentinel}
	secretKey, sessionToken, ok := CompanionEnv(envName)
	if !ok {
		return env
	}
	env[secretKey] = SecretKeySentinel(accessKeyIDSentinel)
	if Session(accessKeyIDSentinel) {
		env[sessionToken] = SessionTokenSentinel(accessKeyIDSentinel)
	}
	return env
}
