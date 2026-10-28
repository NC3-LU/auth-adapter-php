<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final class Claims
{
    /**
     * @param array<mixed> $raw
     */
    public static function normalize(array $raw, AdapterConfig $config): Principal|AuthFailureReason
    {
        $tenant = trim(self::string($raw[$config->tenantClaim] ?? null));
        if ($tenant === '') {
            return AuthFailureReason::Tenant;
        }

        $roles = $raw[$config->rolesClaim] ?? null;

        return new Principal(
            userId: self::string($raw['sub'] ?? null),
            email: self::string($raw['email'] ?? null),
            emailVerified: ($raw['email_verified'] ?? null) === true,
            username: self::string($raw['preferred_username'] ?? null),
            tenant: $tenant,
            roles: is_array($roles) ? array_values(array_filter($roles, static fn ($role) => is_string($role) && $role !== '')) : [],
        );
    }

    private static function string(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }
}
