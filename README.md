# auth-adapter-php

Auth adapter (PHP): provider-neutral OIDC login for NC3 products. It implements the
[auth-adapter-contract](https://github.com/NC3-LU/auth-adapter-contract) so a product
depends only on the six contract methods, never on an identity provider SDK.

Requires PHP 8.5 or later.

```sh
composer require nc3/auth-adapter
```

## Development

Requires PHP 8.5 on `PATH`. With [mise](https://mise.jdx.dev) installed, `mise.toml` in the repo selects it.

```sh
git submodule update --init
composer install
git config core.hooksPath .githooks
composer verify
```

The third line activates the git hooks once per clone. `composer install` does the same
automatically. The hooks run `composer verify` before each commit and check that the
commit subject follows Conventional Commits.
