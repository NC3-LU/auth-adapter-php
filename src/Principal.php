<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final class Principal
{
    /**
     * @param list<string> $roles
     */
    public function __construct(
        public readonly string $userId,
        public readonly string $email,
        public readonly bool $emailVerified,
        public readonly string $username,
        public readonly string $tenant,
        public readonly array $roles,
    ) {
    }
}
