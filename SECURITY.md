# Security

## Model

- **Authentication.** Session JWTs (HS256, signed with `JWT_SECRET`) and
  long-lived API tokens (`hf_` prefix, only a SHA-256 hash is stored).
  Signatures are verified with a constant-time compare; expiry is enforced.
- **Authorization.** Scopes `read`, `write`, `delete`, `admin` from the user
  and their groups, capped by the scopes of the API token in use. Private
  repositories require an authenticated reader. Anonymous access is
  read-only and can be disabled with `HF_ALLOW_ANONYMOUS_READ=false`.
- **Passwords.** bcrypt with the default cost; minimum 8 characters. Login
  failures for unknown users still run a bcrypt compare to keep timing
  uniform. Disabled users cannot log in or use tokens.
- **LFS upload links** carry an HMAC grant bound to the object id and valid
  for two hours, because the client sends no Authorization header on that
  request. The uploaded bytes must hash to the object id or the request
  fails.
- **Paths.** Namespace and repository names match
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`; file paths are cleaned and any `..`
  segment is rejected before touching the filesystem.
- **Audit.** Logins, repository and file mutations, token and user changes
  are appended to `audit/audit.log` with IP and user agent.
- **Transport.** The server speaks plain HTTP. Terminate TLS in front of it
  (Ingress, reverse proxy) and set `HF_PUBLIC_URL` to the https URL.
  Outbound TLS (remotes, S3, OIDC, webhooks) verifies against the system
  roots plus `HF_CA_CERTS`; TLS 1.2 is the minimum.
- **Repository access.** Administrators can restrict a repository to
  groups; the check is enforced server-side on every read and write.
- **Single sign-on.** OIDC authorization code flow with PKCE, signed
  short-lived flow cookie, JWKS-verified ID tokens; see below.

## Hardening checklist

1. Set `JWT_SECRET` (32 random bytes) and `HF_ADMIN_PASSWORD`; the defaults
   are logged as warnings at startup.
2. Change or delete the bootstrap admin after creating real accounts.
3. Restrict `CORS_ALLOW_ORIGIN` to the UI origin.
4. Decide on `HF_ALLOW_ANONYMOUS_READ`.
5. Keep `$HF_STORAGE_DIR` on a volume with restrictive permissions; it holds
   password hashes and token hashes (`users.json`, `tokens.json`, mode 0600).
6. Run as the non-root user the container image provides (uid 65532 on the
   Wolfi image), with a read-only root filesystem and no capabilities; the
   Helm chart and kustomize manifests do this.
7. Keep secrets out of git: the Helm chart generates them or defers to
   External Secrets Operator.

## Known gaps

- No rate limiting or brute-force lockout on `/api/login`.
- No token rotation for sessions; a leaked JWT is valid until expiry.
- `/metrics` and `/health` are unauthenticated.
- Settings sections are stored as free-form JSON and not validated.

## Reporting

Open a private issue or contact the maintainer directly; include the
affected route and a reproduction.

## Single sign-on

OIDC uses the authorization code flow with PKCE and a signed, short-lived
flow cookie holding state, nonce and verifier. ID tokens are verified
(signature via JWKS, issuer, audience, expiry, nonce). The session token is
handed to the UI in the URL fragment of a return URL that must be on the
UI, public or requesting origin. The client secret is stored in
`oidc.json` under the storage directory and never returned by the API.
