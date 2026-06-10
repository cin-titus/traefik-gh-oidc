// cache_test.go — internal package tests to cover jwksCache branches
// that require direct struct access.
package traefik_gh_oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var internalTestKey, _ = rsa.GenerateKey(rand.Reader, 2048)

func jwksHandlerFor(key *rsa.PrivateKey, kid string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := base64.URLEncoding.EncodeToString(key.PublicKey.N.Bytes())
		e := base64.URLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kid": kid, "alg": "RS256", "kty": "RSA", "n": n, "e": e},
			},
		})
	})
}

// TestGet_FreshCacheHit covers: ok && !stale → return k, nil (top branch).
func TestGet_FreshCacheHit(t *testing.T) {
	srv := httptest.NewServer(jwksHandlerFor(internalTestKey, "k1"))
	defer srv.Close()

	c := newJWKSCache(srv.URL)
	// First call populates cache.
	k1, err := c.get("k1")
	if err != nil || k1 == nil {
		t.Fatalf("first get failed: %v", err)
	}
	// Second call: key exists, not stale → hits "return k, nil" top branch.
	k2, err := c.get("k1")
	if err != nil || k2 == nil {
		t.Fatalf("second get (fresh hit) failed: %v", err)
	}
}

// TestGet_StaleRefreshSuccessKIDFound covers the bottom "return k, nil"
// after a successful refresh where kid IS found.
func TestGet_StaleRefreshSuccessKIDFound(t *testing.T) {
	srv := httptest.NewServer(jwksHandlerFor(internalTestKey, "k1"))
	defer srv.Close()

	c := newJWKSCache(srv.URL)
	// Warm cache.
	if _, err := c.get("k1"); err != nil {
		t.Fatal(err)
	}
	// Force stale.
	c.fetchAt = time.Time{}

	// get() → stale → refresh succeeds → kid found → bottom "return k, nil".
	k, err := c.get("k1")
	if err != nil || k == nil {
		t.Fatalf("stale+refresh+found failed: %v", err)
	}
}

// TestGet_StaleRefreshFailKIDInCache covers: refresh fails BUT key still
// in stale cache → "if ok { return k, nil }" inside the error branch.
func TestGet_StaleRefreshFailKIDInCache(t *testing.T) {
	good := httptest.NewServer(jwksHandlerFor(internalTestKey, "k1"))

	c := newJWKSCache(good.URL)
	// Warm cache.
	if _, err := c.get("k1"); err != nil {
		t.Fatal(err)
	}

	// Close good server so refresh will fail.
	good.Close()
	// Force stale so refresh is attempted.
	c.fetchAt = time.Time{}

	// get() → stale → refresh fails → key still in cache → return k, nil  ← TARGET LINE
	k, err := c.get("k1")
	if err != nil {
		t.Fatalf("expected stale fallback to succeed, got: %v", err)
	}
	if k == nil {
		t.Fatal("expected non-nil key from stale cache")
	}
}
