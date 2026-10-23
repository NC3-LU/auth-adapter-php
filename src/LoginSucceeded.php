<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final readonly class LoginSucceeded
{
    public function __construct(
        public Principal $principal,
        public string $sessionId,
        public string $returnTo,
    ) {
    }
}
