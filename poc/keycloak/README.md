# Keycloak proof of concept

This isolated Docker Compose project runs Keycloak for local evaluation. It does not modify or depend on the repository's main Compose project.

## Start

The local `.env` file contains the bootstrap administrator password. It is ignored by Git and must not be committed or shared.

```sh
cd poc/keycloak
docker compose up -d
docker compose ps
```

Open the administration console at <http://localhost:18080>. The temporary bootstrap administrator username is `admin`; its generated local password is stored in `.env`. Before relying on this instance long term, create a permanent administrator and then remove the temporary bootstrap account, following the [Keycloak admin bootstrapping guidance](https://www.keycloak.org/server/bootstrap-admin-recovery).

## Stop

```sh
docker compose down
```

The named `keycloak-data` volume is retained by this command, so the local realm data survives a normal stop and restart.

## Scope and limitations

- The image is pinned to Keycloak `26.8.2`.
- The server uses Keycloak development mode and its embedded development database. It is for local evaluation only, not production.
- The HTTP listener is bound to loopback only. The canonical local issuer is `http://localhost:18080/realms/<realm>`; localhost is suitable for browser-based WebAuthn development, but this is not a production hostname or TLS setup.
- A persistent Docker volume stores local Keycloak state. Do not remove it unless you explicitly intend to erase this POC's realm data.
- No application realm, synthetic human test user, OAuth client, or service account is provisioned yet; only Keycloak's `master` realm and temporary bootstrap administrator exist. Configure application resources only after the OIDC and passkey proof profile is qualified.

Official container documentation: <https://www.keycloak.org/server/containers>
