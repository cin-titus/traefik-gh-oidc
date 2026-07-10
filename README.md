# traefik-gh-oidc

A Traefik middleware plugin that validates GitHub Actions OIDC tokens (JWT) to protect routes.

## Usage

```yaml
experimental:
  plugins:
    traefik-gh-oidc:
      moduleName: github.com/cin-titus/traefik-gh-oidc
      version: v0.1.0

http:
  middlewares:
    github-oidc-auth:
      plugin:
        traefik-gh-oidc:
          allowedRepos:
            - your-org/your-repo
            - your-org/*
          allowedBranches:
            - refs/heads/main
            - refs/head/*
          stripHeader: true
```

## Configuration

| Option | Type | Default | Description |
|---|---|---|---|
| `allowedRepos` | `[]string` | `[]` | Allowed `owner/repo` (empty = allow all) |
| `allowedOrgs` | `[]string` | `[]` | Allowed GitHub orgs (empty = allow all) |
| `allowedBranches` | `[]string` | `[]` | Allowed refs (empty = allow all) |
| `headerName` | `string` | `Authorization` | Header carrying the JWT |
| `stripHeader` | `bool` | `true` | Remove header before forwarding |

## GitHub Actions

```yaml
permissions:
  id-token: write

steps:
  - name: Call protected API
    run: |
      TOKEN=$(curl -sSL \
        -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \