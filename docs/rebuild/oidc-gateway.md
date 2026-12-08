# Browser SSO for read-only A.S.E. access

The optional oauth2-proxy integration delegates OIDC discovery, authorization-code login with S256 PKCE, ID-token signature and claim verification, and browser sessions to oauth2-proxy. A verified member of the configured identity-provider group reaches A.S.E. through a dedicated read-only credential. Use one A.S.E. instance and database per organization when isolation is required. Provider authentication logs identify the user. A.S.E. receives the shared gateway credential.

## Configure the gateway

1. Configure a confidential web application at the identity provider with an exact HTTPS callback, for example `https://audit.example.com/oauth2/callback`. Request the `openid email profile groups` scopes and signed ID tokens with a verified email and the group identifiers in the `groups` array.
2. Run A.S.E. on its loopback endpoint with separate operator and auditor tokens. Pass the gateway only `ASE_GATEWAY_AUTHORIZATION`, containing the literal `Bearer ` prefix and the auditor token. A gateway serving selected project APIs can use a project-scoped token instead. The aggregate dashboard requires an instance-wide auditor.
3. Provision oauth2-proxy **7.15.6** and the [gateway configuration](../../rust/integrations/oauth2-proxy.yaml). The provider settings are `ASE_OIDC_ISSUER` (the exact HTTPS issuer), `ASE_OIDC_CLIENT_ID`, `ASE_OIDC_CLIENT_SECRET` and `ASE_OIDC_GROUP` (one authorized group identifier). Supply an independent random 32-byte, base64-encoded `OAUTH2_PROXY_COOKIE_SECRET` through the gateway service’s secret manager. Treat environment substitutions as administrator-controlled configuration.
4. Route the dedicated public HTTPS origin to oauth2-proxy on loopback. Set the callback to match the identity-provider registration and the email domain to match your organization.

```sh
oauth2-proxy --alpha-config /etc/ase/oauth2-proxy.yaml \
  --redirect-url https://audit.example.com/oauth2/callback \
  --email-domain example.com --api-route '^/api/' \
  --cookie-name __Host-ase-audit --cookie-secure=true --cookie-httponly=true \
  --cookie-samesite=lax --cookie-expire=15m
```

Open `https://audit.example.com/?sso=1` to load the dashboard through the authenticated browser session. Disconnect clears the gateway session. The identity provider controls its own sign-out and reauthentication policy. The gateway replaces the incoming Authorization header before the request reaches A.S.E. The application's existing endpoint permissions enforce the assigned role. Direct A.S.E. connections continue to use ordinary bearer credentials.

Deploy an independent gateway hostname, IdP application, cookie secret and upstream credential for each organization or distinct access group. Only the TLS frontend should reach the gateway listener. Session lifetime bounds the delay before group membership is rechecked. Confirm the real tenant’s issuer, audience, group mapping, key rotation and sign-out during owner validation. [oauth2-proxy OIDC configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/providers/oidc/) · [header injection and alpha configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/alpha-config/)

## Reproduce the local qualification

```sh
python3 rust/qualification/oidc.py /absolute/path/to/ase /absolute/path/to/oauth2-proxy
```

The fixture requires Python with PyJWT and cryptography, the A.S.E. binary and oauth2-proxy 7.15.6. It runs a loopback test issuer with a temporary RSA signing key, performs the browser redirect and PKCE exchange, verifies read-only session access, checks that a caller-supplied operator token cannot authorize a write, and exercises denied credentials. The fixture uses disposable local HTTP endpoints. Production uses HTTPS and secure cookies. [Upstream release](https://github.com/oauth2-proxy/oauth2-proxy/releases/tag/v7.15.6)
