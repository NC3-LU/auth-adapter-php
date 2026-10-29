<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final readonly class Principal
{
    /**
     * @param list<string> $roles
     */
    public function __construct(
        public string $userId,
        public string $email,
        public bool $emailVerified,
        public string $username,
        public string $tenant,
        public array $roles,
    ) {
    }
}
