# mountainash-auth-client — Integration Guide

**Audience:** developers integrating `mountainash-auth-client` into a transport,
client, or service layer (the canonical consumer today is `mountainash-transport`).

Start with the [runnable recipes](../examples/) for complete offline examples,
or the [README quick start](../README.md#quick-start). See [typing](typing.md)
for the public profile and credential contracts.

`mountainash-auth-client` is the **single source of truth** for authentication in the
mountainash stack. It owns:

1. **Auth profiles** — declarative credential carriers (`TokenAuthProfile`, `IAMAuthProfile`, …).
2. **`emit()`** — the one primitive that injects a profile's credentials into an SDK client's kwargs.
3. **OAuth flow lifecycle + callback servers** — `OAuthFlow`/`OAuth1Flow` resolvers and `LocalCallbackServer`/`ManualCallbackServer`.

It depends on `mountainash-settings` (the `Profile`/`Registry`/`emit` machinery and the
secrets backend) and is consumed *above* by transport/client layers.

---

## Install

Requires **Python 3.12+**. From the next release, runtime metadata selects
`mountainash-settings>=0.1.0` with no upper cap.

```toml
# pyproject.toml
dependencies = ["mountainash-auth-client"]

# optional extras (only pull what you use):
# [oauth1] → authlib  (OAuth 1.0a 3-legged flow)
# [sftp]   → paramiko (SSH/SFTP auth strategies)
```

`mountainash-auth-client[oauth1]` and `mountainash-auth-client[sftp]` guard their SDKs
behind `require_authlib(...)` / `require_paramiko(...)`, so importing the package without
the extra is safe — the optional dependency is only needed when you actually use that path.

---

## Core concepts

### Auth profiles

Every credential type is a `Profile` subclass with `UPPER_CASE` fields and a stable name.
Profiles carry **only credentials/config** — no SDK clients, and construction performs no I/O.
Emission may read local credential files or create temporary material, as described for each
renderer. Construct profiles directly:

```python
from mountainash_auth_client import TokenAuthProfile, IAMAuthProfile, PasswordAuthProfile

TokenAuthProfile(TOKEN="abc123")
IAMAuthProfile(ACCESS_KEY_ID="AKIA…", SECRET_ACCESS_KEY="…", SESSION_TOKEN="…")
PasswordAuthProfile(USERNAME="u", PASSWORD="p")
```

### `TargetFamily`

The SDK family a profile emits *for*. Only three families are modelled today — the SDKs
auth-client knows how to inject credentials into:

```python
from mountainash_auth_client import TargetFamily
TargetFamily.HTTP      # httpx clients   → Authorization headers, auth= param
TargetFamily.BOTO      # boto3 clients   → aws_access_key_id / _secret / _session_token
TargetFamily.PARAMIKO  # paramiko SSH    → password / key_filename / pkey / gss_* kwargs
```

A given auth profile resolves to a **different strategy per family** — e.g. `PasswordAuthProfile`
emits an HTTP `Authorization: Basic …` header for `HTTP`, but `password=`/`username=` kwargs
for `PARAMIKO`.

### `emit()` — the integration primitive

```python
def emit(self, target: TargetFamily, *, base: dict | None = None) -> dict
```

`emit(target, base=...)` returns **`base` with the profile's credentials layered in** for that
SDK family. This is the *entire* integration surface for credential injection:

```python
import httpx

from mountainash_auth_client import TokenAuthProfile, TargetFamily

base = {"timeout": 30}                                  # your SDK config
kwargs = TokenAuthProfile(TOKEN="abc").emit(TargetFamily.HTTP, base=base)
# → {"timeout": 30, "headers": {"Authorization": "Bearer abc"}}
with httpx.Client(**kwargs) as client:
    request = client.build_request("GET", "https://files.example.com/sales.csv")
```

Contract:
- **`base` is caller-owned** — `emit` takes a shallow copy; it never mutates your dict.
- **`NoAuthProfile` / no credentials → passthrough** — `emit` returns `base` unchanged.
- **Targeted & fail-closed** — auth profiles are target-scoped, so `emit()` with no/unknown
  target raises rather than silently dropping credentials. Always pass the `TargetFamily`.
- **Nested bases** (e.g. an S3 assume-role envelope `{base_kwargs, role_arn, …}`) — emit
  credentials onto the inner `base_kwargs`, not the envelope; the consumer decides this.

---

## Pattern 1 — Credential injection via `emit()` (the primary integration)

This is how a transport/client layer should assemble an authenticated SDK client. The
canonical consumer (`mountainash-transport`) does a **two-stage emit on one family**: the
storage/endpoint profile emits its config, then the auth profile layers credentials onto it.

```python
from mountainash_auth_client import NoAuthProfile, TargetFamily

def build_kwargs(endpoint_profile, auth_profile, family: TargetFamily) -> dict:
    base = endpoint_profile.emit(family)               # SDK config (your layer)
    if auth_profile is None or isinstance(auth_profile, NoAuthProfile):
        return base                                    # no credentials
    if "base_kwargs" in base:                          # nested envelope (e.g. S3 assume-role)
        return {**base, "base_kwargs": auth_profile.emit(family, base=base["base_kwargs"])}
    return auth_profile.emit(family, base=base)        # credentials layered on the same family
```

Then hand `build_kwargs(...)` to your SDK constructor (`httpx.Client(**kwargs)`,
`boto3.client("s3", **kwargs)`, `paramiko.SSHClient().connect(**kwargs)`).

> Reference implementation: `mountainash-transport` `connections/__init__.py::_emit_kwargs`.

### File sources and consumer adapters

Auth profiles inherit settings' source loading. Pass `config_files` and
`env_prefix` directly to a profile, and `secret_store` when its configuration
contains `secret:` references. The [file-backed example](../examples/file_backed_profiles/)
demonstrates TOML defaults with YAML deployment values; the
[configured-secrets example](../examples/configured_secrets/) distinguishes a
configuration reader from an OAuth manager's token store.

For a client envelope such as `{"session": {...}, "retry": {...}}`, the consumer
owns assembly. The [nested adapter example](../examples/nested_client_adapter/)
uses `ProfileField` mappings and an inline `__adapters__` entry on an
application-owned endpoint profile, then applies auth rendering to `session`.
Adapters must copy nested caller dictionaries before changing them: `emit()`
only copies the outer base dictionary.

A consumer needing a different credential shape supplies its own function or
dispatch table. The [SDK credential example](../examples/consumer_credentials/)
converts `TokenAuthProfile.TOKEN` into a typed consumer-owned object. It adds
neither an alias nor an adapter registration to the shared credential class.

### Auth-profile catalogue

| Profile | Key fields | Emits for | Injects |
|---|---|---|---|
| `NoAuthProfile` | — | any | passthrough |
| `TokenAuthProfile` | `TOKEN` | HTTP | `Authorization: Bearer …` |
| `JWTAuthProfile` | `TOKEN` | HTTP | `Authorization: Bearer …` |
| `PasswordAuthProfile` | `USERNAME`, `PASSWORD` | HTTP / PARAMIKO | Basic header / `username`+`password` |
| `IAMAuthProfile` | `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY`, `SESSION_TOKEN`, `ROLE_ARN`, `PROFILE_NAME` | BOTO | `aws_access_key_id`/`_secret_access_key`/`_session_token` |
| `KerberosAuthProfile` | `SERVICE_NAME`, `PRINCIPAL`, `KEYTAB` | PARAMIKO | `gss_auth`/`gss_host`/`gss_kex` |
| `CertificateAuthProfile` | `CERTIFICATE`/`CERTIFICATE_PATH`, `PRIVATE_KEY`/`PRIVATE_KEY_PATH`, `PASSPHRASE` | HTTP / PARAMIKO | loaded client-identity `SSLContext` in `verify` / `key_filename`/`pkey` + `passphrase` |
| `OAuth1AuthProfile` | `CONSUMER_KEY`, `CONSUMER_SECRET`, `ACCESS_TOKEN`, `ACCESS_TOKEN_SECRET` | HTTP | authlib `auth=` (OAuth1 signing) |
| `OAuth2AuthProfile` | `CLIENT_ID`, `CLIENT_SECRET`, `ACCESS_TOKEN`, `REFRESH_TOKEN`, `SCOPE` | HTTP | `Authorization: Bearer …` (from `ACCESS_TOKEN`) |

`WindowsAuthProfile`, `AzureADAuthProfile` and `ServiceAccountAuthProfile` also
describe credentials, but currently provide no built-in target renderers.
Consumer-specific shapes should be rendered by consumer-owned adapters.

### Client certificates for HTTP

For `TargetFamily.HTTP`, `CertificateAuthProfile` loads the client identity into a
new `ssl.SSLContext` and returns kwargs with `verify=<that context>`. Your application
builds the HTTPX client from those kwargs. Client identity is separate from server
trust: trust comes from the caller's `verify` input, not from the profile.

```python
import ssl
from mountainash_auth_client import CertificateAuthProfile, TargetFamily

# Path form
profile = CertificateAuthProfile(
    CERTIFICATE_PATH="alice.pem", PRIVATE_KEY_PATH="alice.key", PASSPHRASE="pp",
)
kwargs = profile.emit(TargetFamily.HTTP, base={"verify": "private-ca.pem", "timeout": 10})

# In-memory (secret) form
profile = CertificateAuthProfile(CERTIFICATE=cert_pem, PRIVATE_KEY=key_pem)
kwargs = profile.emit(TargetFamily.HTTP, base={"verify": "private-ca.pem"})

# Context factory: the factory is an emission input, not an HTTPX kwarg
def make_context():
    context = ssl.create_default_context(cafile="private-ca.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context

kwargs = profile.emit(TargetFamily.HTTP, base={
    "verify": make_context, "trust_env": False, "timeout": 10,
})
# kwargs["verify"] is the newly created SSLContext, never the factory.
```

- **Ownership:** a `verify` factory MUST return a fresh, exclusively owned `SSLContext`
  on each call. It is called once per emission and its TLS policy is preserved. Freshness
  is a documented obligation, not checked at runtime.
- **Existing context refused:** passing an `SSLContext` directly as `verify` raises
  `TypeError`, because loading identity into a shared context would change every
  other user of it. Pass a factory instead.
- **CA settings:** `verify` may be omitted/`True` (SSL_CERT_FILE, then SSL_CERT_DIR when
  `trust_env` is enabled, otherwise certifi), `False` (verification disabled), a string CA
  file or CA directory path, or a factory.
- **Source precedence:** `CERTIFICATE_PATH`/`PRIVATE_KEY_PATH` take precedence over the
  in-memory `CERTIFICATE`/`PRIVATE_KEY` for the same role. A certificate containing its
  key needs no separate key; an explicit separate key overrides that embedded key.
  `PASSPHRASE` is supplied non-interactively, with an empty password when absent.
- **Temporary lifecycle:** path inputs are loaded directly. In-memory inputs are written
  to private standard-library temporary storage and deleted before successful emission.
  Failure also triggers cleanup; if the OS refuses deletion, emission fails rather than
  returning kwargs. This does not promise zeroization or that nothing touches disk.
- **Errors:** missing or malformed material, wrong passphrase, mismatched key and
  unreadable files raise `ValueError` without secret values. A failing factory raises a
  static `ValueError` with no native cause or detail. A legacy `cert` entry in `base`
  is dropped from the output; your original dict is not changed.
- **Reuse:** the emitted context may be reused to recreate clients with the same identity.
  Repeated emissions return separate contexts.
- **Transport:** the `StorageFacade` transport does not yet support certificate
  authentication; this is a planned follow-up, so use the emitted kwargs from your own
  HTTPX client for now.

Secret fields (`*_SECRET`, `PASSWORD`, …) are `SecretStr`. Built-in renderers
unwrap them when needed; consumers using `emit()` need not unwrap fields first.
Custom consumer-owned adapters may unwrap at their own SDK boundary. Emitted
kwargs and acquired `TokenCredential` values contain usable plaintext secrets.

`CONST_AUTH_PROFILES` enumerates the modes for registry/config use:
`NONE, PASSWORD, TOKEN, JWT, OAUTH1, OAUTH2, IAM, AZURE_AD, WINDOWS, KERBEROS, CERTIFICATE, SERVICE_ACCOUNT`.

---

## Pattern 2 — OAuth flow lifecycle (resolvers + acquire seam)

For OAuth providers the token must be *resolved* (cached → refreshed → authorized → persisted)
before it can be emitted. auth-client owns this lifecycle; integrate at the **resolver** seam.

### Resolvers (client-agnostic — recommended for custom binding)

```python
from mountainash_auth_client import OAuthFlow              # OAuth2
from mountainash_auth_client.oauth.oauth1.flow import OAuth1Flow

# OAuth2: cache → refresh → authorize → persist → access token
token = OAuthFlow(provider, token_store=store).resolve_access_token(
    auth_profile, auto_authorize=False, callback_server=None,
)  # -> str ; raises AuthorizationRequired when no usable token and auto_authorize=False

# OAuth1: cache → authorize → persist → token pair
oauth_token, oauth_token_secret = OAuth1Flow(provider, token_store=store).resolve_token_pair(
    auth_profile, auto_authorize=False, callback_server=None,
)  # -> tuple[str, str]
```

Bind the resolved token onto **your** endpoint config via `emit()`:

```python
from mountainash_auth_client import TokenAuthProfile, TargetFamily

token = OAuthFlow(provider, token_store=store).resolve_access_token(auth_profile)
kwargs = TokenAuthProfile(TOKEN=token).emit(TargetFamily.HTTP, base=my_endpoint_config)
client = httpx.Client(**kwargs)
```

This lets transport keep its per-endpoint httpx config (timeouts, TLS, redirects)
while reusing auth-client's lifecycle. Here `store` is the raw, open store selected
by the application, as shown below. Downstream callers must migrate to this interface.

### Token acquisition seam (`acquire()` / `acquire_auth()`)

`OAuth2TokenManager` and `OAuth1TokenManager` are the lifecycle entry points. They resolve a
token (cache → refresh → authorize → persist) and return a credential you can emit directly:

```python
from mountainash_auth_client import OAuth2TokenManager, TokenAuthProfile, TargetFamily
from mountainash_settings.secrets import FilesystemBackend

# root, provider and auth_profile are supplied by the application.
with FilesystemBackend(root) as store:
    manager = OAuth2TokenManager(provider, auth_profile, token_store=store)
    cred = manager.acquire()  # TokenCredential; non-interactive
    kw = TokenAuthProfile(TOKEN=cred.access_token).emit(TargetFamily.HTTP)
    # Use kw with the consumer's transport inside this application-owned lifetime.
    # Any creds_provider callback using manager must finish before store closes.
```

For OAuth 1.0a, `OAuth1TokenManager(provider, auth_profile, token_store=store).acquire_auth()` returns an `httpx.Auth` signer for
`RequestCreds(auth=…)` — OAuth1 is per-request signing, not a Bearer header, so the signer is
passed directly rather than emitted as headers.

**Error contract:** acquisition may raise `AuthorizationRequired` when no usable token exists
and interactive authorization is disabled, or a response-backed `TokenRefreshError`.
Native failures before a response raise safe `RuntimeError`; operation-policy rejection
retains safe `PermissionError`. When a consumer translates these errors, it should inspect
their types and structured fields rather than provider prose or native HTTPX/Authlib chains.

`TokenCredential` exposes the effective `scope` and canonical `client_id` as well
as owned `registration` and `session_metadata` JSON dictionaries. Response scope
takes precedence over requested scope, including an explicit empty scope.
Exchange falls back to the requested scope when omitted; refresh falls back to
the previous effective grant, never a new provider default. Unknown scope remains
`None`. Standalone `refresh(..., previous=tokens)` supplies this prior context.

Public clients (`TOKEN_ENDPOINT_AUTH_METHOD="none"`) send a supplied client ID
without a client secret, for both form and JSON requests. Managed refresh uses
the saved issued ID before the configured bootstrap ID. Legacy public-client
refresh without either identity remains supported.

### Consumer-local OAuth2 flow methods

Subclass `OAuthFlow` to supply provider-specific behavior without copying its HTTP
or persistence code:

| Method | Contract |
|---|---|
| `authorization_parameters(context)` | Additional authorization query fields |
| `token_parameters(context)` | Additional exchange/refresh body fields |
| `process_callback(params, context)` | Effective client ID and approved registration dictionary |
| `validate_token_response(response, context, previous, candidate)` | Validate raw identity material; return the complete approved token result |
| `validate_credential(credential)` | Enforce the consumer's operation permission policy |
| `revoke_remote(record)` | One bounded remote revocation attempt; return confirmation |

`OAuth2Context` contains grant type, client ID, exact redirect URI, scope, state,
detached registration/session metadata, and an attempt-local mutable `data` map.
Use `data` for a nonce rather than shared “last attempt” state on the flow.
Wire operations accept keyword-only `previous=` for prior approved context.
Generated state, PKCE, client-auth, code, grant and redirect fields are reserved:
extension collisions raise `ValueError` before HTTP.

Exact state and OAuth error/code checks precede `process_callback`. Raw token
response validation precedes any persistence; unknown response fields are not
retained automatically. An adapter must validate new identity material before
retaining it under `session_metadata`. Keep non-secret registration information
under `registration`; do not place ID tokens there.

Select the consumer flow through the public manager factory. Here
`validate_identity` is an application-supplied validator: it owns signature,
issuer/audience, nonce/account and omission policy, and returns only approved
session metadata (including an ID token only if explicitly retained).

```python
from mountainash_settings.secrets import JSONValue
from mountainash_auth_client import OAuth2Context, OAuthFlow, OAuth2TokenManager, TokenCredential
from mountainash_auth_client.oauth.records import OAuth2Tokens

def report_flow_factory(validate_identity):
    class ReportFlow(OAuthFlow):
        def token_parameters(self, context: OAuth2Context) -> dict[str, str]:
            return {"resource": "https://reports.example.com"}

        def validate_token_response(
            self, response: dict[str, JSONValue], context: OAuth2Context,
            previous: OAuth2Tokens | None, candidate: OAuth2Tokens,
        ) -> OAuth2Tokens:
            candidate["session_metadata"] = validate_identity(response, context, previous)
            return candidate

        def validate_credential(self, credential: TokenCredential) -> None:
            if "reports.read" not in (credential.scope or "").split():
                raise PermissionError("Missing reports.read permission")

    return ReportFlow

manager = OAuth2TokenManager(
    provider, auth_profile, token_store=store,
    flow_factory=report_flow_factory(validate_identity),
)
credential = manager.acquire()
```

`OAuthFlowFactory` also accepts a closure with the flow constructor's keyword
arguments (`token_store`, `callback_server`), so application dependencies need no
registry. `status()` and local `revoke()` never construct a flow.

`resolve_credential()` owns acquisition; manager `acquire()`/`refresh()` and
string-returning convenience methods return projections of the same accepted
snapshot without rereading the store. Every acquisition path applies
`validate_credential`, including explicitly auto-authorizing resolution.
Explicit `manager.authorize()` instead saves a trusted grant without requiring
permission for a particular operation. A valid narrowed refresh and rotated
refresh token are saved **before** an operation-permission error is raised.
Consumers should override `validate_token_response` for trust policy, not use
operation acceptance as a substitute for identity validation.

Hook failures are sanitized at these boundaries. A `validate_token_response` failure
after a response retains the actual status in the corresponding token error and does
not replace the accepted record. `validate_credential` rejection preserves the
`PermissionError` category, including for errno-less errors, but discards arbitrary
exception prose and unsafe chains. Token rotation still persists before that rejection.

### Selected token store and ownership

Both lifecycle managers require an explicit `token_store=` implementing settings'
`ClearableSecretStore`: `get`, `set`, `delete`, `is_cleared`, and per-key `transaction`.
There is no token-store registry, implicit backend, or provider-name lookup.
Flows may omit the store for wire-only authorization/exchange operations; persistence
operations require it and report missing capabilities as errors.

Managers also require credential profiles with an application-defined
`persist_key()`. For example:

```python
from mountainash_auth_client import OAuth2AuthProfile

class ReportCredentials(OAuth2AuthProfile):
    def persist_key(self) -> str:
        return "reports_app.report_user"

auth_profile = ReportCredentials(CLIENT_ID="reports-client", SCOPE="reports.read")
```

Choose keys that distinguish accounts sharing the store. Built-in auth profiles
do not supply `persist_key()`. Interactive OAuth2 authorization requires a
non-empty client ID even when `TOKEN_ENDPOINT_AUTH_METHOD="none"`. Cached flow
resolvers can accept key-only objects; see the [typing contracts](typing.md).

Pass the **raw store** to managers and flows, never a pre-namespaced wrapper.
auth-client applies `oauth` exactly once, retaining `persist_key()`, token field names,
clear markers, and on-disk addressing. A clear marker takes precedence over stale data.
Store errors propagate rather than becoming a missing token or successful authentication.

The application constructs and closes the store (for example, with
`with FilesystemBackend(root) as store:` above). Provision the root directory before
opening it. Managers and flows borrow it and never close it.
Refresh read/decision/exchange/write is serialized per key. Managed authorization
captures a package-owned epoch under that transaction, runs interactively outside
the lock, then saves only if the epoch still matches.

Configured credential profiles remain data consumed by existing, consumer-selected
renderers. Acquired OAuth tokens live in the selected store; selecting that store
does not mutate renderers or turn configured profiles into acquired-token records.
Non-OAuth credential emission needs no token store.

### Sign-out versus local revoke

`manager.sign_out()` (or `flow.sign_out(auth_profile)`) attempts remote revocation
once through `revoke_remote`, then clears the session locally. It retains only the
canonical issued `client_id`, non-secret `registration` and a fresh cancellation
epoch. Access/refresh tokens, scope, expiry and `session_metadata` are removed.
The registration-only record reports `CLEARED`; a later sign-in reuses its issued
client ID before the configured bootstrap ID.

`SignOutResult.remote_confirmed` is separate from local clearing. Unsupported
remote revocation or an ordinary remote exception yields `False`; a storage
failure propagates instead of reporting success. Cleanup is attempted on
process-control interruption, but that interruption is not swallowed.

Sign-out serializes with refresh under the selected record's transaction, so
the adapter sees the latest rotated credentials. Pending authorization with an
older epoch cannot restore the session: its tokens are offered to remote cleanup
outside the lock, then `AuthorizationCancelled(remote_confirmed=...)` is raised.
A newer accepted session is not overwritten. Ordinary simultaneous authorizations
are not made “latest attempt wins.”

`manager.revoke()` remains **local-only** and deletes the entire record, including
registration. Neither it nor `status()` constructs a flow or makes a network call.
Invalid-grant/invalid-token refresh cleanup retains this local-delete behavior.

Adapters must bound remote request timeouts and classify metadata correctly; ID
tokens belong to session metadata, not registration. Remote revocation semantics
are provider-owned and may affect more than one token family. Sign-out cannot
recall already delivered credentials or guarantee cleanup after process death.
Cross-process ordering is only as strong as the selected store's transaction
contract; memory-store evidence establishes one-process behavior only.

### Callback servers (interactive authorize)

When `auto_authorize=True` and no token is cached, the flow runs the authorization-code
exchange via a **callback server**. auth-client provides:

- `LocalCallbackServer` — binds a localhost port, opens the browser (with a print fallback), waits for the redirect, guarantees socket cleanup.
- `ManualCallbackServer` — out-of-band: prints the URL, reads the pasted redirect/code. (`extract_code_from_input`, `prompt_for_code` are the free functions behind it.)

Configure loopback collection through the existing factory, for example
`callback_server=lambda: LocalCallbackServer(host="127.0.0.1", path="/auth/callback")`.
The host must be `localhost` or a loopback IP; IPv6 addresses are supported.
Only the configured path completes collection, against one total timeout.
Manual URL parsing preserves all query fields, including registration and errors.

Built-in manual presentation and browser-failure fallback print the full
authorization URL. If an adapter adds sensitive parameters such as
`id_token_hint`, use an injected collector with suitable presentation or omit
the hint; do not send those URLs to captured logs.

Pass a `CallbackServerFactory` (a `Callable[[], CallbackServerProtocol]`) as `callback_server=`
to a manager or flow constructor, or as a per-call override on a flow's resolver
or `authorize()`. Flows select built-ins through `redirect_mode` (`"local_server"`
or `"manual"`); managers use `authorize(mode=...)`.

For example, with a configured provider, credential profile and open token store:

```python
manager = OAuth2TokenManager(provider, auth_profile, token_store=store)
manager.authorize(mode="manual", manual_redirect_uri="https://reports.example.com/callback")
credential = manager.acquire()
```

This is a live operation: register the redirect with the provider and paste the
complete callback URL, including its state. OAuth2 rejects a bare code without
matching state. `acquire()` remains non-interactive; `revoke()` removes local
tokens and does not call a provider revocation endpoint.

---

## Errors

```python
from mountainash_auth_client import (
    AuthorizationRequired,     # no usable token & auto_authorize=False
    TokenExchangeError,        # token endpoint failed during code exchange
    TokenRefreshError,         # refresh failed
    CallbackError,             # base for callback failures
    AuthorizationDeniedError,  # provider returned ?error= on the callback
    AuthorizationCancelled,   # earlier attempt cancelled; remote_confirmed describes cleanup
    MalformedCallbackError,    # callback missing code/verifier
    CallbackTimeoutError,      # callback wait timed out (also a TimeoutError)
)
```

`TokenExchangeError` and `TokenRefreshError` enforce safe attributes in their constructors:

| Attribute | Retained value |
|---|---|
| `url` | Safe display location, not the original request URL |
| `status_code` | Actual integer HTTP response status, including 200 for malformed successful responses |
| `error_code` | Recognised token code, or `None` |
| `body` | JSON containing only that recognised `error`, or `""` |

Recognised token codes are `invalid_request`, `invalid_client`, `invalid_grant`,
`unauthorized_client`, `unsupported_grant_type`, `invalid_scope`, and `invalid_token`.
Only the last recovery-specific codes `invalid_grant` and `invalid_token` trigger
credential clearing during acquisition; unknown errors preserve the prior record.
There is no synthetic status for a pre-response failure: that path raises `RuntimeError`.

`AuthorizationDeniedError.error` retains `invalid_request`, `unauthorized_client`,
`access_denied`, `unsupported_response_type`, `invalid_scope`, `server_error`, or
`temporarily_unavailable`; otherwise it is `unknown_error`. Its `description` is
always empty. Provider descriptions and unknown error strings are not available
through token or denial exceptions.

Hierarchical display locations omit userinfo, query and fragment. Hostnames and
paths remain visible; do not put credentials there. OAuth error boundaries discard
unsafe native causes and contexts. OSError errno/strerror may survive through a
fresh cause without filenames; other native details are limited to class names.
Missing optional Authlib remains an actionable `ImportError`.

Importing an OAuth flow installs process-wide HTTPX/httpcore emitter filters without
changing handlers or levels. HTTPX keeps method, safe URL and numeric status;
httpcore keeps event identity only. Reason phrases, headers and native exception
repr are not retained. Root/profile-only imports do not install those filters.

Environment ingestion, blank/custom prefixes and credential emission are unchanged.

If your layer exposes its own exception hierarchy, **translate at the boundary** (catch
auth-client's, re-raise yours) rather than leaking auth-client's types — this is what transport
does to preserve its public `AuthorizationRequired` contract.

---

## Integration checklist

1. **Depend on** `mountainash-auth-client` (+ `[oauth1]`/`[sftp]` extras only if used). The settings dependency supplies `mountainash_settings.secrets`; there is no separate secrets dependency.
2. **Credential injection:** call `auth_profile.emit(family, base=sdk_config)` and feed the result to your SDK constructor. Treat `NoAuthProfile`/`None` as passthrough; layer onto nested `base_kwargs` when present.
3. **Pick the family explicitly** — `emit()` is fail-closed; never call it untargeted.
4. **OAuth:** select and own a raw `ClearableSecretStore`, pass `token_store=store` to `OAuth2TokenManager(provider, auth_profile, token_store=store).acquire()` (OAuth2) or `OAuth1TokenManager(provider, auth_profile, token_store=store).acquire_auth()` (OAuth1), then render the acquired credential for your endpoint config. Provide a `callback_server` factory if you support interactive authorize.
5. **Render at the consumer boundary** — use `emit()` for built-in targets or a consumer-owned adapter for another shape; keep plaintext credentials out of logs.
6. **Errors:** catch auth-client's error types; translate to your own at the boundary if you have a public contract.
7. **Don't fork** the flow/callback/connection code into your layer — import it. auth-client is the single source of truth (transport's former fork was deleted; see its connections-dedup spec).

---

## Reference

- Canonical `emit()` consumer: `mountainash-transport` `connections/` (factory `_emit_kwargs`). `mountainash-wearables` consumes the `acquire()` + `creds_provider`/`emit(HTTP)` seam — http-client builds the authenticated client from the emitted kwargs.
- [Emission design](https://github.com/mountainash-io/mountainash-central/blob/main/04.planning/mountainash-auth-client/superpowers/specs/2026-06-12-unified-profile-kwargs-emission-design.md).
- [Connections-dedup design](https://github.com/mountainash-io/mountainash-central/blob/main/04.planning/mountainash-auth-client/superpowers/specs/2026-06-13-connections-dedup-design.md) — why transport imports auth-client instead of forking.
- [Central specifications and plans](https://github.com/mountainash-io/mountainash-central/blob/main/04.planning/mountainash-auth-client/superpowers/INDEX.md), including the OAuth split phases.
