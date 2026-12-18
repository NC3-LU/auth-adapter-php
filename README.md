# auth-adapter-php

Auth adapter (PHP): provider-neutral OIDC login for NC3 products. It implements the
[auth-adapter-contract](https://github.com/NC3-LU/auth-adapter-contract) so a product
depends only on the six contract methods, never on an identity provider SDK.

Requires PHP 8.3.36 or later.

```sh
composer require nc3/auth-adapter
```

## Zitadel

The adapter reads the contract's claims, `https://nc3.lu/tenant` and `https://nc3.lu/roles`.
When the identity provider does not emit them, it falls back to Zitadel's native claims:
`urn:zitadel:iam:user:resourceowner:id` for the tenant and the keys of
`urn:zitadel:iam:org:project:roles` for the roles.

Zitadel only sends the tenant claim when its reserved scope is requested, so pass it as an
extra scope:

```php
$config = AdapterConfig::fromEnv($_ENV, extraScopes: ['urn:zitadel:iam:user:resourceowner']);
```

Claims missing from the ID token are filled in from the UserInfo endpoint. ID token claims
always win, and a UserInfo response for a different `sub` is ignored.

Search for `#IdPChange` in `src/` to find what to update when switching providers.

## Development

Requires PHP 8.3.36 or later on `PATH`. With [mise](https://mise.jdx.dev) installed, `mise.toml` in the repo selects one.

```sh
git submodule update --init
composer install
git config core.hooksPath .githooks
composer verify
```

The third line activates the git hooks once per clone. `composer install` does the same
automatically. The hooks run `composer verify` before each commit and check that the
commit subject follows Conventional Commits.
