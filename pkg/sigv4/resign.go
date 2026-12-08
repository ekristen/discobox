package sigv4

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// ErrSignatureMismatch is a request whose signature its own sentinel key does
// not reproduce: the request was changed after it was signed, or this
// package canonicalizes it otherwise than its signer did.
var ErrSignatureMismatch = errors.New("canonical request differs")

// Verify checks signed's signature over req with secretAccessKey and
// payloadHash, and answers the path encoding that reproduced it: S3 signs the
// escaped path, every other service escapes it once more, and which one a
// sandbox's SDK used is read from which one verifies.
func Verify(req *http.Request, signed *Signed, secretAccessKey, payloadHash string) (Encoding, error) {
	key := DeriveKey(secretAccessKey, signed.Scope)
	for _, encoding := range []Encoding{EncodeTwice, EncodeOnce} {
		canonical, err := Canonicalize(req, signed.SignedHeaders, payloadHash, encoding, signed.Presigned)
		if err != nil {
			return 0, err
		}
		if Equal(Signature(key, StringToSign(signed.Date, signed.Scope, canonical)), signed.Signature) {
			return encoding, nil
		}
	}
	return 0, ErrSignatureMismatch
}

// Credentials are what a request is signed again with: the real access key
// ID, a session's token (empty for a long-lived key), and the key derived for
// Scope.
type Credentials struct {
	AccessKeyID  string
	SessionToken string
	Key          []byte
	Scope        Scope
}

// Resign signs req again, as signed says it was signed, with creds at now:
// the same SignedHeaders, path encoding and payload hash, a new X-Amz-Date,
// and the session token set to creds' (or taken out for a long-lived key,
// which narrows what is signed and never widens it). It signs no header the
// request did not already sign.
func Resign(req *http.Request, signed *Signed, encoding Encoding, payloadHash string, creds Credentials, now time.Time) error {
	date := now.UTC().Format(TimeFormat)
	signedHeaders := slices.Clone(signed.SignedHeaders)
	if signed.Presigned {
		return resignQuery(req, signedHeaders, encoding, payloadHash, creds, date)
	}
	if !slices.Contains(signedHeaders, "x-amz-date") {
		return errors.New("X-Amz-Date is not signed")
	}
	req.Header.Set(HeaderDate, date)
	tokenSigned := slices.Contains(signedHeaders, "x-amz-security-token")
	switch {
	case creds.SessionToken != "" && !tokenSigned:
		return errors.New("a session needs X-Amz-Security-Token signed, and the request did not sign it")
	case creds.SessionToken != "":
		req.Header.Set(HeaderSecurityToken, creds.SessionToken)
	default:
		req.Header.Del(HeaderSecurityToken)
		signedHeaders = slices.DeleteFunc(signedHeaders, func(name string) bool { return name == "x-amz-security-token" })
	}
	canonical, err := Canonicalize(req, signedHeaders, payloadHash, encoding, false)
	if err != nil {
		return err
	}
	signature := Signature(creds.Key, StringToSign(date, creds.Scope, canonical))
	req.Header.Set(HeaderAuthorization, Authorization(creds.AccessKeyID, creds.Scope, signedHeaders, signature))
	return nil
}

func resignQuery(req *http.Request, signedHeaders []string, encoding Encoding, payloadHash string, creds Credentials, date string) error {
	values, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return err
	}
	values.Del(QuerySignature)
	values.Set(QueryCredential, creds.AccessKeyID+"/"+creds.Scope.String())
	values.Set(QueryDate, date)
	_, tokenSigned := values[QuerySecurityToken]
	switch {
	case creds.SessionToken != "" && !tokenSigned:
		return errors.New("a session needs X-Amz-Security-Token in the presigned query, and the request has none")
	case creds.SessionToken != "":
		values.Set(QuerySecurityToken, creds.SessionToken)
	default:
		values.Del(QuerySecurityToken)
	}
	req.URL.RawQuery = EncodeQuery(values)
	canonical, err := Canonicalize(req, signedHeaders, payloadHash, encoding, true)
	if err != nil {
		return err
	}
	signature := Signature(creds.Key, StringToSign(date, creds.Scope, canonical))
	req.URL.RawQuery += "&" + QuerySignature + "=" + signature
	return nil
}

// Sign signs req, as a client does, over signedHeaders with secretAccessKey
// at now: the control plane's own STS calls, and tests standing in for a
// sandbox's SDK. It sets X-Amz-Date and, given a session token, the
// security token header, both signed.
func Sign(req *http.Request, accessKeyID, secretAccessKey, sessionToken string, scope Scope, signedHeaders []string, payloadHash string, encoding Encoding, now time.Time) error {
	date := now.UTC().Format(TimeFormat)
	scope.Date = now.UTC().Format(DateFormat)
	req.Header.Set(HeaderDate, date)
	signedHeaders = append(slices.Clone(signedHeaders), "x-amz-date")
	if sessionToken != "" {
		req.Header.Set(HeaderSecurityToken, sessionToken)
		signedHeaders = append(signedHeaders, "x-amz-security-token")
	}
	slices.Sort(signedHeaders)
	signedHeaders = slices.Compact(signedHeaders)
	canonical, err := Canonicalize(req, signedHeaders, payloadHash, encoding, false)
	if err != nil {
		return err
	}
	signature := Signature(DeriveKey(secretAccessKey, scope), StringToSign(date, scope, canonical))
	req.Header.Set(HeaderAuthorization, Authorization(accessKeyID, scope, signedHeaders, signature))
	return nil
}
