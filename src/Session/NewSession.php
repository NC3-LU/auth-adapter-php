<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Session;

use Nc3\AuthAdapter\Principal;

final readonly class NewSession
{
    public function __construct(
        public Principal $principal,
        public string $sub,
        public ?string $sid,
        public string $idToken,
        public string $accessToken,
        public ?string $refreshToken,
    ) {
    }
}
