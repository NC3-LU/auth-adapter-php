# auth-adapter-php

Auth adapter (PHP): provider-neutral OIDC login for NC3 products. It implements the
[auth-adapter-contract](https://github.com/NC3-LU/auth-adapter-contract) so a product
depends only on the six contract methods, never on an identity provider SDK.

Requires PHP 8.5 or later.

```sh
composer require nc3/auth-adapter
```

## Development

```sh
git submodule update --init
composer install
composer verify
```

`composer install` points git hooks at `.githooks`, which run `composer verify` before
each commit and check the commit subject follows Conventional Commits.
