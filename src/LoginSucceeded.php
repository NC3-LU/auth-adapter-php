<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final class LoginSucceeded
{
    public function __construct(
        public readonly Principal $principal,
        public readonly string $sessionId,
        public readonly string $returnTo,
        public readonly string $sessionCookie,
    ) {
    }
}
