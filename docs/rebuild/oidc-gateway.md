# Optional identity gateways for the A.S.E. API

The dashboard login shell and static assets can be served before sign-in.
Saved evidence requires authentication when a gateway or other credentials
are configured. A credential-free loopback instance supports a read-only
dashboard. Keep that mode behind a trusted local boundary.

The optional oauth2-proxy integration delegates OIDC discovery, authorization-code login with S256 PKCE, ID-token signature and claim verification, and browser sessions to oauth2-proxy. A verified member of the configured identity-provider group reaches A.S.E. through a dedicated read-only credential. Use one A.S.E. instance and database per organization when isolation is required. Provider authentication logs identify the user. A.S.E. receives the shared gateway credential.

## Configure the gateway

1. Configure a confidential web application at the identity provider with an exact HTTPS callback, for example `https://audit.example.com/oauth2/callback`. Request the `openid email profile groups` scopes and signed ID tokens with a verified email and the group identifiers in the `groups` array.
2. Run A.S.E. on its loopback endpoint with separate operator and auditor tokens. Pass the gateway only `ASE_GATEWAY_AUTHORIZATION`, containing the literal `Bearer ` prefix and the auditor token. A gateway serving selected project APIs can use a project-scoped token instead. The authenticated aggregate API requires an instance-wide auditor.
3. Provision oauth2-proxy **7.15.6** and the [gateway configuration](../../integrations/oauth2-proxy.yaml). The provider settings are `ASE_OIDC_ISSUER` (the exact HTTPS issuer), `ASE_OIDC_CLIENT_ID`, `ASE_OIDC_CLIENT_SECRET` and `ASE_OIDC_GROUP` (one authorized group identifier). Supply an independent random 32-byte, base64-encoded `OAUTH2_PROXY_COOKIE_SECRET` through the gateway service’s secret manager. Treat environment substitutions as administrator-controlled configuration.
4. Route the dedicated public HTTPS origin to oauth2-proxy on loopback. Set the callback to match the identity-provider registration and the email domain to match your organization.

```sh
oauth2-proxy --config /etc/ase/oauth2-proxy-dashboard.cfg --alpha-config /etc/ase/oauth2-proxy.yaml \
  --redirect-url https://audit.example.com/oauth2/callback \
  --email-domain example.com --api-route '^/api/' \
  --cookie-name __Host-ase-audit --cookie-secure=true --cookie-httponly=true \
  --cookie-samesite=lax --cookie-expire=15m
```

Install the [dashboard route configuration](../../integrations/oauth2-proxy-dashboard.cfg) if the same proxy serves the dashboard. It lets the browser load the login shell, static assets, and sign-in availability. API and evidence routes require a gateway session or the appropriate bearer credential on a direct private connection.

Deploy an independent gateway hostname, IdP application, cookie secret and upstream credential for each organization or distinct access group. Only the TLS frontend should reach the gateway listener. Session lifetime bounds the delay before group membership is rechecked. Confirm the real tenant’s issuer, audience, group mapping, key rotation and sign-out during owner validation. [oauth2-proxy OIDC configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/providers/openid_connect) · [header injection and alpha configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/alpha-config/)

## Optional operator SSO

Use a separate gateway, protected hostname, OIDC application, cookie secret and IdP **operator** group. Keep the read-only gateway and ordinary operator token independent. The operator gateway authenticates the browser, checks membership in its configured group and replaces authorization and identity headers before forwarding them to A.S.E.

On the A.S.E. service, set `ASE_OPERATOR_GATEWAY_CONFIG` to an administrator-owned JSON file and `ASE_OPERATOR_GATEWAY_TOKEN` to a separate random secret of 32 to 1024 visible ASCII characters. The gateway token must differ from every operator, auditor and project credential. Restart A.S.E. after changing the mapping or rotating the token.

```json
{
  "issuer": "https://identity.example.com/tenant",
  "group": "ase-production-operators",
  "origin": "https://operators.example.com"
}
```

On the separate gateway, use the [operator gateway configuration](../../integrations/oauth2-proxy-operator.yaml). Set `ASE_OIDC_OPERATOR_GROUP` and `ASE_OIDC_ISSUER` to the same values as the A.S.E. policy. Use its own `ASE_OIDC_CLIENT_ID`, `ASE_OIDC_CLIENT_SECRET` and `OAUTH2_PROXY_COOKIE_SECRET`. Supply `ASE_OPERATOR_GATEWAY_AUTHORIZATION` containing `Bearer ` followed by the dedicated gateway token. Run the earlier proxy command with the operator configuration, the callback `https://operators.example.com/oauth2/callback` and cookie name `__Host-ase-operators`. Route that public HTTPS hostname to the operator gateway's separate loopback listener, port 4181. Keep gateway configuration, the upstream credential and the local reverse-proxy routing under administrator control.

All operator API mutations require exactly one browser Origin header matching the configured HTTPS origin byte for byte. The TLS frontend must preserve the browser's Origin. The gateway overwrites caller-supplied identity headers with the subject from the verified ID token and the configured issuer and approved group. A.S.E. binds these headers to the dedicated gateway token, checks issuer and group, and records `oidc:<issuer>#<sub>` as the principal for authorized and origin-denied mutation attempts. Preserve both issuer and case-sensitive subject when correlating the journal with IdP records.

The proxy is part of the trusted authentication boundary. Anyone holding its upstream bearer can assert the identity and origin headers directly. Keep that bearer out of browsers, repository jobs, shared gateway installations and logs. Use a distinct A.S.E. instance and database for each tenant trust boundary. Browser sign-out clears the gateway cookie. The configured cookie lifetime bounds reauthentication for a removed group member.

## Reproduce the local qualification

```sh
python3 qualification/oidc.py /absolute/path/to/ase /absolute/path/to/oauth2-proxy
```

The fixture requires Python with PyJWT and cryptography, the A.S.E. binary and oauth2-proxy 7.15.6. Both gateway configurations are exercised. It runs a loopback test issuer with a temporary RSA signing key, performs the browser redirect and PKCE exchange, verifies read-only session access, checks that a caller-supplied operator token cannot authorize a write, and exercises denied credentials. The operator flow checks missing, null and cross-site Origins, a same-origin write after forged headers are overwritten, and per-user audit attribution. The fixture uses disposable local HTTP endpoints. Production uses HTTPS and secure cookies. [Upstream release](https://github.com/oauth2-proxy/oauth2-proxy/releases/tag/v7.15.6)

## Project-scoped customer API gateway

Use this gateway to limit authenticated API calls to a configured set of
target IDs. The signed-in dashboard uses the customer gateway's configured project scope.
Use a separate instance and database for audiences that must have isolated
findings.

1. Keep A.S.E. on its loopback listener. Co-locate OAuth2 Proxy in the same
   private network namespace and expose only the proxy through the HTTPS
   frontend. For containers, keep the backend port unpublished. Do not route the
   public origin directly to A.S.E. Keep machine bearer traffic on a separate
   private path. Use a separate A.S.E. instance and database for each organization
   that requires tenant isolation.
2. Set `ASE_CUSTOMER_GATEWAY_CONFIG` on A.S.E. to an administrator-owned policy
   file. Set `ASE_CUSTOMER_GATEWAY_TOKEN` to a dedicated, random bearer secret
   distinct from all API and operator gateway credentials. Both are required to
   enable this mode. Grant the IdP group only the explicit target IDs it should
   read. The gateway cannot write, list other projects, or use instance-wide
   auditor routes.

   ```json
   {
     "issuer": "https://identity.example.com/tenant",
     "group": "ase-storefront-developers",
     "origin": "https://audit.example.com",
     "targets": [12, 34]
   }
   ```

3. Register `https://audit.example.com/oauth2/callback` as an exact IdP
   redirect. Use [the customer OAuth2 Proxy configuration](../../integrations/oauth2-proxy-customer.yaml)
   with OAuth2 Proxy 7.15.6. Set `ASE_OIDC_ISSUER` and `ASE_OIDC_GROUP`
   to the policy values, and supply `ASE_OIDC_CLIENT_ID`,
   `ASE_OIDC_CLIENT_SECRET`, `OAUTH2_PROXY_COOKIE_SECRET` and
   `ASE_CUSTOMER_GATEWAY_AUTHORIZATION` using a secret manager. Set
   `ASE_CUSTOMER_GATEWAY_AUTHORIZATION` to the literal prefix `Bearer `
   followed by the same dedicated secret. Keep that value on the server.
4. Direct the frontend to the customer proxy listener at `127.0.0.1:4180`.
   Strip inbound `Authorization` and all `X-Ase-Oidc-*` headers on that
   public route. Strip caller-supplied forwarding headers and set the
   frontend's own trusted forwarding values. OAuth2 Proxy independently drops
   and replaces the three A.S.E. identity headers with its verified subject and
   configured issuer and group. A.S.E. requires the dedicated credential and
   exactly one valid value for each identity header on authenticated API calls. Existing operator, auditor and project API
   bearer credentials retain their permissions on the private API path.
5. Disable gateway request logging and configure the HTTPS frontend to omit
   authorization headers, cookies and query strings from access logs, including
   on OAuth callback routes. Use a private Redis session store so IdP tokens stay
   on the server and the browser holds an opaque, HttpOnly session ticket.
   Supply `OAUTH2_PROXY_REDIS_CONNECTION_URL` through the secret manager.

```sh
oauth2-proxy --config /etc/ase/oauth2-proxy-dashboard.cfg --alpha-config /etc/ase/oauth2-proxy-customer.yaml \
  --redirect-url https://audit.example.com/oauth2/callback \
  --email-domain example.com --api-route '^/api/' --skip-provider-button=true \
  --session-store-type=redis \
  --cookie-name __Host-ase-customer --cookie-secure=true --cookie-httponly=true \
  --cookie-samesite=lax --cookie-expire=15m --request-logging=false
```

Use a separate host and credential for the existing operator gateway. The
legacy shared-auditor proxy is for standalone deployments. In customer mode
authenticated API traffic uses the customer or operator gateway identity. Multiple
organizations use independent proxy, IdP, credential and database boundaries.

Set the Slack destination's `dashboard_base_url = "https://audit.example.com/?sso=1"`
to a dashboard address the intended Slack readers can reach. The Slack alert
links to the critical findings and full technical report for the saved
evaluation after sign-in. Existing links retain their evaluation, package-group, and finding selection.

To qualify customer mode locally, capture the synthetic Slack payload using
`qualification/slack_alert.py` on an isolated network where
`hooks.slack.com` resolves to the loopback TLS receiver. Pass the capture to
the OIDC fixture with `--slack /path/to/slack-after.json` and
`--redis-url redis://127.0.0.1:6379` for a disposable loopback Redis instance.
Set `--browser-executable /path/to/chromium` when using a system browser. The
customer fixture uses Playwright and a temporary OIDC issuer.
