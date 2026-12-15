package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// accessVerifier checks the signed token Cloudflare Access attaches to each
// request, so the tunnel never serves a visitor Access has not admitted.
type accessVerifier struct {
	issuer   string
	aud      string
	certsURL string

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

func newAccessVerifier(cfg *AccessConfig) *accessVerifier {
	team := strings.TrimSuffix(strings.TrimPrefix(cfg.Team, "https://"), "/")
	if !strings.Contains(team, ".") {
		team += ".cloudflareaccess.com"
	}
	issuer := "https://" + team
	return &accessVerifier{issuer: issuer, aud: cfg.Aud, certsURL: issuer + "/cdn-cgi/access/certs"}
}

func (v *accessVerifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if key := v.keys[kid]; key != nil && time.Since(v.fetched) < time.Hour {
		return key, nil
	}
	if v.keys != nil && time.Since(v.fetched) < 10*time.Second {
		return nil, errors.New("unknown signing key")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(v.certsURL)
	if err != nil {
		return nil, fmt.Errorf("fetching Access keys: %w", err)
	}
	defer resp.Body.Close()
	var body struct {
		Keys []struct{ Kid, N, E string } `json:"keys"`
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("fetching Access keys: %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("reading Access keys: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range body.Keys {
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	v.keys, v.fetched = keys, time.Now()
	if key := keys[kid]; key != nil {
		return key, nil
	}
	return nil, errors.New("unknown signing key")
}

func (v *accessVerifier) verify(token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("no Access token")
	}
	var header struct{ Alg, Kid string }
	var claims struct {
		Aud any     `json:"aud"`
		Iss string  `json:"iss"`
		Exp float64 `json:"exp"`
	}
	decode := func(part string, into any) error {
		data, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, into)
	}
	if decode(parts[0], &header) != nil || decode(parts[1], &claims) != nil {
		return errors.New("malformed Access token")
	}
	if header.Alg != "RS256" {
		return errors.New("unexpected token algorithm")
	}
	key, err := v.key(header.Kid)
	if err != nil {
		return err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errors.New("malformed Access token")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return errors.New("bad Access token signature")
	}
	if claims.Iss != v.issuer {
		return errors.New("Access token is from another team")
	}
	if time.Now().Unix() >= int64(claims.Exp) {
		return errors.New("Access token expired")
	}
	audOK := false
	switch aud := claims.Aud.(type) {
	case string:
		audOK = aud == v.aud
	case []any:
		for _, item := range aud {
			audOK = audOK || item == v.aud
		}
	}
	if !audOK {
		return errors.New("Access token is for another application")
	}
	return nil
}

func accessToken(r *http.Request) string {
	if token := r.Header.Get("Cf-Access-Jwt-Assertion"); token != "" {
		return token
	}
	if cookie, err := r.Cookie("CF_Authorization"); err == nil {
		return cookie.Value
	}
	return ""
}
