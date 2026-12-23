# Auth Adapter

OIDC authentication adapter for single sign-on. Handles the Authorization Code flow with PKCE, session management, and back-channel logout.

## The shared contract

This adapter is the PHP implementation of the shared contract in the [auth-adapter-contract](https://github.com/NC3-LU/auth-adapter-contract) repo. The contract fixes the six public methods, the `Principal` shape, the closed set of failure reasons, and the configuration names, so every adapter behaves identically regardless of language. Where this README and the contract disagree, the contract wins.

## Architecture

The adapter bridges your application and an OIDC identity provider:

- **`AuthAdapter`** is the main API for login, logout, and session queries
- **`Discovery`** makes the HTTP calls to the IdP (discovery document, token exchange, JWKS, UserInfo) through any PSR-18 client
- **`IdTokenVerifier`** checks the signature and claims of ID tokens and logout tokens
- **`SessionStoreInterface`** holds server-side sessions (you provide the implementation, for example database or Redis)
- **`TransactionStoreInterface`** keeps ephemeral login state (PKCE verifier, nonce, state)
- **`Claims::normalize()`** maps IdP claims to the `Principal` contract

## Switching Identity Providers

The adapter is configured for **Zitadel** by default. To use a different IdP:

### 1. Update claim mappings

In your application code, pass custom claim names when constructing `AdapterConfig`. If your IdP needs specific OAuth scopes requested for those claims to actually come back, pass `extraScopes` too:

```php
<?php

$config = new AdapterConfig(
    issuer: 'https://id.your-idp.com',
    clientId: 'your-client-id',
    clientSecret: $secret,
    redirectUri: 'https://app.example.com/callback',
    tenantClaim: 'https://your-org.com/tenant',
    rolesClaim: 'https://your-org.com/roles',
    // Only if your IdP requires it, e.g. Zitadel's reserved urn:zitadel:iam:user:resourceowner scope.
    extraScopes: ['your-idp-specific-scope'],
);
```

`AuthAdapterInterface` itself stays the same, only the values change. `Discovery` is never touched for an IdP swap.

### 2. Update native claim names (if needed)

If the new IdP has a different native claim shape (fallback when mapped claims are absent), edit `src/Claims.php`:

```php
<?php

// #IdPChange: Zitadel's native claim names, read when the mapped claims are absent.
private const ZITADEL_ROLES_CLAIM = 'urn:zitadel:iam:org:project:roles';
private const ZITADEL_ORG_ID_CLAIM = 'urn:zitadel:iam:user:resourceowner:id';
```

**Look for:** `#IdPChange` comment above the constants.

### 3. Test against new IdP claims

Update test claim constants in `tests/ClaimsTest.php`:

```php
<?php

private const TENANT = 'https://test.example.com/tenant';
private const ROLES = 'https://test.example.com/roles';
```

## Configuration

Required environment variables:

- `OIDC_ISSUER` is the IdP issuer URL (must use `https`)
- `OIDC_CLIENT_ID` is the OAuth client ID
- `OIDC_CLIENT_SECRET` is the OAuth client secret (never in code)
- `OIDC_REDIRECT_URI` is the callback URL

Optional:

- `SESSION_TTL_SECONDS` defaults to 1200 (20 min)
- `OIDC_POST_LOGOUT_REDIRECT_URI` is where the IdP sends the browser after logout. Must be registered on the OIDC client. Without it the IdP shows its own default page instead of returning to the product.

Load via `AdapterConfig::fromEnv($_ENV)`. It uses the default claim names (`https://nc3.lu/tenant` and `https://nc3.lu/roles`). Construct `AdapterConfig` directly to set your own.

## Setup

Requires PHP 8.3.36 or later. The package is not on Packagist, so add this repository to your `composer.json` first:

```json
"repositories": [
    { "type": "vcs", "url": "https://github.com/NC3-LU/auth-adapter-php" }
]
```

```sh
composer require nc3/auth-adapter
```

```php
<?php

use Nc3\AuthAdapter\AdapterConfig;
use Nc3\AuthAdapter\AuthAdapter;
use Nc3\AuthAdapter\Oidc\Discovery;

// 1. Load configuration from environment variables
$config = AdapterConfig::fromEnv($_ENV, extraScopes: ['urn:zitadel:iam:user:resourceowner']);

// 2. Create the adapter with a PSR-18 client, PSR-17 factories and your two stores
$adapter = new AuthAdapter(
    $config,
    new Discovery($httpClient, $requestFactory, $streamFactory, $config),
    $transactionStore, // implements TransactionStoreInterface
    $sessionStore,     // implements SessionStoreInterface
);

// 3. Use the adapter for authentication
```

Any PSR-18 client works. With Guzzle, `GuzzleHttp\Client` is the client and one `GuzzleHttp\Psr7\HttpFactory` serves as both factories. Set a timeout on the client, the adapter does not add one.

Environment variables required:

- `OIDC_ISSUER=https://id.your-idp.com`
- `OIDC_CLIENT_ID=your-client-id`
- `OIDC_CLIENT_SECRET=your-secret`
- `OIDC_REDIRECT_URI=https://app.example.com/callback`

## API

### The Principal

Every successful login and session lookup hands product code the same user object, defined by the shared contract:

```php
<?php

final readonly class Principal
{
    public string $userId;
    public string $email;
    public bool $emailVerified;
    public string $username;
    public string $tenant;
    /** @var list<string> */
    public array $roles;
}
```

### Failure reasons

`completeLogin` returns one of exactly two outcomes, a `LoginSucceeded` or an `AuthFailed` carrying a `reason`. The reason is always one of `expired`, `audience`, `nonce`, `tenant`, `signature`, `idp-unreachable` (the `AuthFailureReason` enum). No library exceptions cross this boundary. The tenant claim is required and must not be empty. A token without it is rejected rather than defaulted, because an empty tenant would bypass the isolation between customers.

Claims missing from the ID token are filled in from the UserInfo endpoint. ID token claims always win, and a UserInfo response for a different `sub` is ignored.

### Login flow

```php
<?php

// 1. Start: generate authorize URL
$url = $adapter->beginLogin($returnTo);
header('Location: ' . $url);

// 2. Callback: exchange code for session
$result = $adapter->completeLogin($_GET);
if ($result instanceof LoginSucceeded) {
    // Keep only the opaque session id, in your own server-side session or an
    // HttpOnly, Secure, SameSite=Lax cookie.
    $_SESSION['sso_session_id'] = $result->sessionId;
    header('Location: ' . $result->returnTo);
} else {
    http_response_code(401);
    echo 'Login failed: ' . $result->reason->value;
}
```

`completeLogin` takes the callback's query parameters (`state` and `code`). The `redirect_uri` sent to the IdP during the code exchange always comes from the configured `OIDC_REDIRECT_URI`, never from the request, so it is not affected by a reverse proxy rewriting the `Host` header. It must match the value registered at the IdP exactly.

The adapter sets no cookie. Bind the login to the browser yourself: remember the `state` parameter of the URL returned by `beginLogin` in the browser's session and compare it on the callback, otherwise a callback URL can be replayed in another browser.

The ID token stays on the server, in the session store. Only the opaque session id reaches the browser.

### Session lookup

```php
<?php

$principal = $adapter->getPrincipal($sessionId);
if ($principal !== null) {
    echo $principal->userId, ' ', implode(',', $principal->roles);
}
```

Every hit slides the idle timeout forward. A session idle for longer than the TTL expires and the user logs in again.

### Role check

```php
<?php

$adapter->hasRole($principal, 'app-a:analyst'); // true only on an exact match
$adapter->hasRole($principal, 'analyst');       // false, no prefix logic and no implication
```

### Logout

```php
<?php

$redirectUrl = $adapter->beginLogout($sessionId);
unset($_SESSION['sso_session_id']);
header('Location: ' . $redirectUrl);
```

### Back-channel logout (IdP to your server)

When a session ends at the IdP, it POSTs a signed `logout_token` to your endpoint and the matching product sessions are deleted, no browser involved. `$adapter->backChannelLogout($token)` is the primitive. It throws on an invalid token, including one that carries no `sub`, so catch that and answer 400.

### HTTP helpers

The PHP adapter ships no HTTP helpers, because every framework has its own request and response objects. The back-channel endpoint is a few lines in your code. It must accept a form POST without a CSRF token:

```php
<?php

try {
    $adapter->backChannelLogout((string) ($_POST['logout_token'] ?? ''));
    http_response_code(200);
} catch (Throwable) {
    http_response_code(400); // empty body
}
```

## Logging

The adapter does not log and takes no logger. Log in your own code: the `reason` of an `AuthFailed`, and the exception caught around `beginLogin`, `beginLogout` and `backChannelLogout` (these throw when the IdP cannot be reached or a token is invalid). Never log tokens or the client secret.

## Production

The adapter ships no session or transaction store. Implement both interfaces on a backend that every process shares:

```php
<?php

$adapter = new AuthAdapter(
    $config,
    new Discovery($httpClient, $requestFactory, $streamFactory, $config),
    new RedisTransactionStore($redis), // or a cache-backed store
    new DatabaseSessionStore($db),     // or RedisSessionStore, etc.
);
```

`TransactionStoreInterface::take()` must return a login transaction at most once. `SessionStoreInterface` must be able to delete by subject, and by subject plus `sid`, for back-channel logout. The in-memory stores in `tests/Support/` show the expected behaviour and are for tests only.

## Tests

`tests/ContractTest.php` runs the shared cases from `auth-adapter-contract`, pinned as a submodule at `./contract`. After cloning, run:

```sh
git submodule update --init
```

Without it, that test file fails because the fixtures are missing.

Run with `composer test`, or `composer verify` to run PHPStan as well. Coverage includes:

- Scope construction, base scopes and extra scopes
- Claim normalization, including the Zitadel native claims and their precedence
- The UserInfo claim merge and its fallback
- Failing closed when the IdP is unreachable
- Logout through the IdP, with and without a session
- Back-channel logout token validation

Search for `#IdPChange` in the codebase to find all places that need updating when switching providers.

## Development

Requires PHP 8.3.36 or later on `PATH`. With [mise](https://mise.jdx.dev) installed, `mise.toml` in the repo selects one.

```sh
git submodule update --init
composer install
git config core.hooksPath .githooks
composer verify
```

The third line activates the git hooks once per clone. `composer install` does the same automatically. The hooks run `composer verify` before each commit and check that the commit subject follows Conventional Commits.

## Contributing

Open a focused pull request with the output of `composer verify`, and add your name to [AUTHORS.md](AUTHORS.md).

## Support, security, and license

For project enquiries, contact **info@lhc.lu**.

Report security issues privately through [GitHub Security Advisories](https://github.com/NC3-LU/auth-adapter-php/security/advisories) or **abuse@lhc.lu**. Do not include credentials or tokens in public issue reports.

This library is developed by the **National Cybersecurity Competence Center (NC3)**, part of the **Luxembourg House of Cybersecurity**, and is licensed under the **MIT License**. See [LICENSE](LICENSE) for the full license text.
