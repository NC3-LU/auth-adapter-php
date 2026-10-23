<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Session;

final readonly class LoginTransaction
{
    public function __construct(
        public string $state,
        public string $nonce,
        public string $codeVerifier,
        public string $returnTo,
        public int $expiresAt,
    ) {
    }
}
