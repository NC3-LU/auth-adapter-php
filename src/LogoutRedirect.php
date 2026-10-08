<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final class LogoutRedirect
{
    public function __construct(
        public readonly string $redirectUrl,
        public readonly string $cookie,
    ) {
    }
}
