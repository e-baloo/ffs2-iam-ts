# Repository guidance

## Machine authentication and token decisions

Before changing machine `client_credentials`, machine access JWTs, or the upstream provider boundary, read the canonical [ADR-048/049/051 record](docs/adr/ADR-048-049-051-machine-token-provider-boundary.md).

- IAM is the stable machine token endpoint and issuer; machine clients and consuming APIs must not depend directly on Keycloak tokens or claims.
- Keycloak is the initial upstream provider behind a replaceable adapter. Human OIDC remains redirect-based and is a separate token profile.
- Keep each machine JWT's audience exact to one consuming BC and its PermissionId scopes as ceilings only; current IAM RBAC remains the final authorization decision.
- Treat provider credential validation, token/key publication and rotation, and provider migration as qualification work; do not infer that the approved architecture means those flows or routes are already implemented.
