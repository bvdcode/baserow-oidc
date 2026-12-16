# OpenID Connect for Baserow

This plugin adds one OpenID Connect provider to the login and sign-up pages of self-hosted Baserow 3.0.1. It uses the Baserow authentication registry, account actions and session cookies. Baserow controls whether password sign-in is available. The plugin applies to Baserow instance accounts. Application Builder user sources have a separate authentication system.

## Configure the provider

1. Create the initial Baserow administrator with a password. OIDC becomes available after the first account exists.
2. Register a confidential web client with authorization code flow, PKCE S256, `client_secret_basic`, and scopes `openid email profile`. Set the exact redirect URI to `https://tables.example.org/api/oidc/callback/`, replacing the hostname with your own. Keep the trailing slash.
3. Configure discovery, RS256 signing and a published JWKS with key IDs. Provide a stable `sub`, an `email` and a boolean `email_verified` set to `true`. The display name comes from `name` when available.
4. Set the following environment variables on the backend and workers. Use the same public hostname and scheme for the UI and API. Use HTTPS in production. HTTP is allowed on loopback for local testing.

| Variable | Value |
| --- | --- |
| `BASEROW_PUBLIC_URL` | Public Baserow origin, for example `https://tables.example.org` |
| `BASEROW_OIDC_ISSUER` | Exact discovery issuer, including any realm path and trailing slash if present |
| `BASEROW_OIDC_CLIENT_ID` | Registered client ID |
| `BASEROW_OIDC_CLIENT_SECRET` | Client secret supplied at runtime |
| `BASEROW_OIDC_NAME` | Optional button label, defaults to `OpenID Connect` |
| `BASEROW_OIDC_USE_USERINFO` | Defaults to `false` for profile claims in the ID token. Set to `true` to read profile claims from UserInfo. The subject must match the signed ID token. |

Restart after changing the environment. Omitting the issuer, ID and secret together disables OIDC. Incomplete credentials prevent startup. Keep the secret out of the frontend build and source control.

Run migrations before starting the updated workers. On the first request each worker disables stored providers for retired issuers. An administrator can only enable the configured issuer. Restoring an issuer preserves its account bindings and respects manual disablement, including changes made while the issuer was absent. Keep another working sign-in method available before removing the only configured issuer.

## Plugin archive

Download `baserow-oidc-X.Y.Z.tar.gz` from [GitHub Releases](https://github.com/bvdcode/baserow-oidc/releases). The archive has one plugin under `baserow-oidc-X.Y.Z/plugins/baserow_oidc/`, the layout used by Baserow's `install_plugin.sh --url`. It includes the Django package, migration and Nuxt module.

The stock Baserow 3.0.1 production image serves a prebuilt frontend. Installing the backend alone leaves the login button unavailable. Use the [source installation](#source-installation) below to build the UI with the module before enabling the provider.

## Sign-in behavior

- The browser starts at `/api/oidc/login/`. Each attempt has its own HttpOnly cookie and one-use entry in the shared Django cache. Up to six pending attempts can coexist for ten minutes. The callback checks the browser binding, state, issuer, signature, audience, token lifetime and nonce. Native Baserow session cookies are set on the response. The redirect URL contains no session tokens.
- After cancellation or a temporary provider outage, the OIDC button can resume the invitation and destination in the same browser. Retrying starts a fresh authorization flow. An expired retry requires reopening the invitation. Invalid or revoked invitations are discarded.
- With password sign-in disabled, the OIDC action remains available on the login page after an error. If OIDC is the only sign-in method, automatic redirects also carry workspace invitations.
- A new identity follows Baserow sign-up and workspace invitation policies. Only grant IdP application access to users who should be able to register. No roles or administrator privileges are imported from claims.
- Each identity binds the issuer and subject to one Baserow user. An existing password account with the same email cannot be claimed via OIDC. A changed subject or a changed normalized email requires operator review. Use a distinct test account when verifying the first login.
- On failure, the login page shows a translated error. The backend logs the exception class. Check the exact issuer, callback URL, verified email and registration settings first. Avoid recording callback query strings in proxy access logs.

## Source installation

Use a dedicated checkout of [Baserow 3.0.1](https://gitlab.com/baserow/baserow/-/tree/3.0.1) with Python 3.14, Node 24 and Yarn Classic. Set `BASEROW_SOURCE` to its absolute path and start in the extracted archive root or the plugin repository. Use the same Python environment, PostgreSQL and Redis configuration as the Baserow backend.

```sh
export BASEROW_PLUGIN_DIR="$PWD/plugins"
export DJANGO_SETTINGS_MODULE=baserow.config.settings.base
uv pip install ./plugins/baserow_oidc/backend
baserow migrate
(cd "$BASEROW_SOURCE/web-frontend" && yarn install --frozen-lockfile --ignore-scripts)
cd plugins/baserow_oidc/web-frontend
npm run build
```

The build copies the module into `web-frontend/modules/baserow-oidc` in the dedicated checkout and sets `ADDITIONAL_MODULES`. Deploy its `web-frontend/.output` together with the backend plugin. Start the web server from the Baserow web directory with `node --import ./env-remap.mjs .output/server/index.mjs`.

## Releases

After checks pass on a push to `main`, GitVersion calculates `X.Y.Z`. The release workflow updates the plugin, Python and frontend versions together, tags the release commit as `vX.Y.Z` and attaches `baserow-oidc-X.Y.Z.tar.gz` to GitHub Releases. The full message of the triggering commit provides the release notes and the dated entry in [CHANGELOG.md](https://github.com/bvdcode/baserow-oidc/blob/main/CHANGELOG.md).

To package a local checkout, run `bash scripts/package.sh` at the repository root with Git and jq installed. The script reads the committed plugin version and writes the archive from `HEAD` to `dist/`.

## Development

Run the frontend checks from a source checkout with the Baserow frontend dependencies installed and `BASEROW_SOURCE` set.

```sh
cd plugins/baserow_oidc/web-frontend
npm run lint
npm run test
npm run build
```

For backend tests, use the Baserow development dependencies, an isolated Redis database, and a PostgreSQL role allowed to create test databases. Run from the plugin repository root with `BASEROW_PLUGIN_DIR` and `BASEROW_SOURCE` set as above.

```sh
cd plugins/baserow_oidc/backend
export PYTHONPATH="$PWD/src"
export MYPYPATH="$BASEROW_SOURCE/backend/src:$BASEROW_SOURCE/premium/backend/src:$BASEROW_SOURCE/enterprise/backend/src"
ruff check src tests --exclude migrations
ruff format --check src tests --exclude migrations
mypy src tests
BASEROW_OSS_ONLY=1 pytest -q
```
