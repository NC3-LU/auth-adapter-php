<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Session;

final class LoginTransaction
{
    public function __construct(
        public readonly string $state,
        public readonly string $nonce,
        public readonly string $codeVerifier,
        public readonly string $returnTo,
        public readonly int $expiresAt,
    ) {
    }
}
