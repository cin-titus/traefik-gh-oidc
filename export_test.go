// export_test.go — exposes internals for whitebox testing only.
// Compiled only during `go test`.
package traefik_gh_oidc

import "time"

// ForceStale sets fetchAt to zero so the next get() call treats cache as stale.
func (c *jwksCache) ForceStale() {
	c.mu.Lock()
	c.fetchAt = time.Time{}
	c.mu.Unlock()
}

// SetURL swaps the JWKS endpoint URL (used in tests to simulate server failure).
func (c *jwksCache) SetURL(u string) {
	c.mu.Lock()
	c.url = u
	c.mu.Unlock()
}

// Cache exposes the internal jwksCache of a GitHubOIDC handler.
func (g *GitHubOIDC) Cache() *jwksCache {
	return g.keys
}
