package traefik_gh_oidc

import (
	"context"
	gocrypto "crypto"
	cryptorsa "crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ─────────────────────────────────────────
// Config
// ─────────────────────────────────────────

// Config holds the plugin configuration declared in Traefik's static config.
type Config struct {
	AllowedRepos    []string `json:"allowedRepos,omitempty"`
	AllowedOrgs     []string `json:"allowedOrgs,omitempty"`
	AllowedBranches []string `json:"allowedBranches,omitempty"`
	HeaderName      string   `json:"headerName,omitempty"`
	StripHeader     bool     `json:"stripHeader"`
	JWKSURL         string   `json:"jwksURL,omitempty"`
}

func CreateConfig() *Config {
	return &Config{
		HeaderName:  "Authorization",
		StripHeader: true,
		JWKSURL:     "https://token.actions.githubusercontent.com/.well-known/jwks",
	}
}

// ─────────────────────────────────────────
// Plugin
// ─────────────────────────────────────────

type GitHubOIDC struct {
	next http.Handler
	name string
	cfg  *Config
	keys *jwksCache
}

func New(_ context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
	if cfg.HeaderName == "" {
		cfg.HeaderName = "Authorization"
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = "https://token.actions.githubusercontent.com/.well-known/jwks"
	}
	return &GitHubOIDC{
		next: next,
		name: name,
		cfg:  cfg,
		keys: newJWKSCache(cfg.JWKSURL),
	}, nil
}

func (g *GitHubOIDC) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	raw := req.Header.Get(g.cfg.HeaderName)
	if raw == "" {
		http.Error(rw, "missing token", http.StatusUnauthorized)
		return
	}
	token := strings.TrimPrefix(raw, "Bearer ")
	token = strings.TrimSpace(token)

	claims, err := g.validate(token)
	if err != nil {
		http.Error(rw, fmt.Sprintf("invalid token: %v", err), http.StatusUnauthorized)
		return
	}
	if err := g.authorize(claims); err != nil {
		http.Error(rw, fmt.Sprintf("forbidden: %v", err), http.StatusForbidden)
		return
	}

	if g.cfg.StripHeader {
		req.Header.Del(g.cfg.HeaderName)
	}
	req.Header.Set("X-GitHub-Repository", claims.Repository)
	req.Header.Set("X-GitHub-Ref", claims.Ref)
	req.Header.Set("X-GitHub-Actor", claims.Actor)
	req.Header.Set("X-GitHub-Workflow", claims.Workflow)
	req.Header.Set("X-GitHub-RunID", claims.RunID)

	g.next.ServeHTTP(rw, req)
}

// ─────────────────────────────────────────
// Claims
// ─────────────────────────────────────────

type githubClaims struct {
	Issuer          string `json:"iss"`
	Subject         string `json:"sub"`
	ExpiresAt       int64  `json:"exp"`
	IssuedAt        int64  `json:"iat"`
	Repository      string `json:"repository"`
	RepositoryOwner string `json:"repository_owner"`
	Ref             string `json:"ref"`
	RefType         string `json:"ref_type"`
	Actor           string `json:"actor"`
	Workflow        string `json:"workflow"`
	WorkflowRef     string `json:"workflow_ref"`
	RunID           string `json:"run_id"`
	EventName       string `json:"event_name"`
}

const githubIssuer = "https://token.actions.githubusercontent.com"

func (g *GitHubOIDC) validate(token string) (*githubClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a valid JWT (expected 3 parts)")
	}

	headerJSON, err := base64URLDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header decode: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("header parse: %w", err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("unexpected alg %q, want RS256", header.Alg)
	}

	payloadJSON, err := base64URLDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("payload decode: %w", err)
	}
	var claims githubClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("claims parse: %w", err)
	}

	if claims.Issuer != githubIssuer {
		return nil, fmt.Errorf("unexpected issuer %q", claims.Issuer)
	}

	now := time.Now().Unix()
	if claims.ExpiresAt < now {
		return nil, errors.New("token has expired")
	}
	if claims.IssuedAt > now+30 {
		return nil, errors.New("token issued in the future (clock skew?)")
	}

	pubKey, err := g.keys.get(header.Kid)
	if err != nil {
		return nil, fmt.Errorf("jwks lookup: %w", err)
	}
	if err := verifyRS256(pubKey, parts[0]+"."+parts[1], parts[2]); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	return &claims, nil
}

func matchesPattern(patterns []string, val string) bool {
	for _, p := range patterns {
		if p == val {
			return true
		}
		if strings.HasSuffix(p, "/*") {
			prefix := strings.TrimSuffix(p, "/*")
			if strings.HasPrefix(val, prefix+"/") {
				return true
			}
		}
	}
	return false
}

func (g *GitHubOIDC) authorize(c *githubClaims) error {
	if len(g.cfg.AllowedRepos) > 0 && !matchesPattern(g.cfg.AllowedRepos, c.Repository) {
		return fmt.Errorf("repository %q not in allowed list", c.Repository)
	}
	if len(g.cfg.AllowedOrgs) > 0 && !matchesPattern(g.cfg.AllowedOrgs, c.RepositoryOwner) {
		return fmt.Errorf("owner %q not in allowed list", c.RepositoryOwner)
	}
	if len(g.cfg.AllowedBranches) > 0 && !matchesPattern(g.cfg.AllowedBranches, c.Ref) {
		return fmt.Errorf("ref %q not in allowed list", c.Ref)
	}
	return nil
}

// ─────────────────────────────────────────
// JWKS cache
// ─────────────────────────────────────────

type jwksCache struct {
	url     string
	mu      sync.RWMutex
	keys    map[string]*cryptorsa.PublicKey
	fetchAt time.Time
	ttl     time.Duration
}

func newJWKSCache(url string) *jwksCache {
	return &jwksCache{url: url, ttl: time.Hour, keys: make(map[string]*cryptorsa.PublicKey)}
}

func (c *jwksCache) get(kid string) (*cryptorsa.PublicKey, error) {
	c.mu.RLock()
	k, ok := c.keys[kid]
	stale := time.Now().After(c.fetchAt.Add(c.ttl))
	c.mu.RUnlock()

	if ok && !stale {
		return k, nil
	}
	if err := c.refresh(); err != nil {
		c.mu.RLock()
		k, ok = c.keys[kid]
		c.mu.RUnlock()
		if ok {
			return k, nil
		}
		return nil, err
	}

	c.mu.RLock()
	k, ok = c.keys[kid]
	c.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("kid %q not found in JWKS", kid)
	}
	return k, nil
}

func (c *jwksCache) refresh() error {
	resp, err := http.Get(c.url) //nolint:gosec
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return fmt.Errorf("parse JWKS: %w", err)
	}

	keys := make(map[string]*cryptorsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		nBytes, err := base64URLDecode(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64URLDecode(k.E)
		if err != nil {
			continue
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		keys[k.Kid] = &cryptorsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}
	}

	c.mu.Lock()
	c.keys = keys
	c.fetchAt = time.Now()
	c.mu.Unlock()
	return nil
}

// ─────────────────────────────────────────
// Crypto helpers
// ─────────────────────────────────────────

func verifyRS256(pub *cryptorsa.PublicKey, signingInput, sigB64 string) error {
	sig, err := base64URLDecode(sigB64)
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(signingInput))
	return cryptorsa.VerifyPKCS1v15(pub, gocrypto.SHA256, h[:], sig)
}

func base64URLDecode(s string) ([]byte, error) {
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}

func contains(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}
