<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Session;

use Nc3\AuthAdapter\Principal;

final class SessionRecord
{
    public function __construct(
        public readonly string $sessionId,
        public readonly Principal $principal,
        public readonly string $sub,
        public readonly ?string $sid,
        public readonly string $idToken,
        public readonly string $accessToken,
        public readonly ?string $refreshToken,
        public readonly int $expiresAt,
    ) {
    }
}
