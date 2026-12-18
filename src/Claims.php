<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final class Claims
{
    // #IdPChange: Zitadel's native claim names, read when the mapped claims are absent.
    private const ZITADEL_ROLES_CLAIM = 'urn:zitadel:iam:org:project:roles';
    private const ZITADEL_ORG_ID_CLAIM = 'urn:zitadel:iam:user:resourceowner:id';

    /**
     * @param array<mixed> $raw
     */
    public static function normalize(array $raw, AdapterConfig $config): Principal|AuthFailureReason
    {
        $tenant = trim(self::string($raw[$config->tenantClaim] ?? null));
        if ($tenant === '') {
            $tenant = trim(self::string($raw[self::ZITADEL_ORG_ID_CLAIM] ?? null));
        }
        if ($tenant === '') {
            return AuthFailureReason::Tenant;
        }

        return new Principal(
            userId: self::string($raw['sub'] ?? null),
            email: self::string($raw['email'] ?? null),
            emailVerified: ($raw['email_verified'] ?? null) === true,
            username: self::string($raw['preferred_username'] ?? null),
            tenant: $tenant,
            roles: self::roles($raw, $config),
        );
    }

    /**
     * @param array<mixed> $raw
     *
     * @return list<string>
     */
    private static function roles(array $raw, AdapterConfig $config): array
    {
        $mapped = $raw[$config->rolesClaim] ?? null;
        if (is_array($mapped) && array_is_list($mapped)) {
            return self::nonEmptyStrings($mapped);
        }

        // Zitadel sends an object keyed by role name: {"app:admin": {"<org id>": "<org domain>"}}.
        $native = $raw[self::ZITADEL_ROLES_CLAIM] ?? null;
        if (is_array($native) && !array_is_list($native)) {
            // PHP turns numeric object keys into integers, so cast them back.
            return self::nonEmptyStrings(array_map(strval(...), array_keys($native)));
        }

        return [];
    }

    /**
     * @param array<mixed> $values
     *
     * @return list<string>
     */
    private static function nonEmptyStrings(array $values): array
    {
        $strings = [];
        foreach ($values as $value) {
            if (is_string($value) && $value !== '') {
                $strings[] = $value;
            }
        }

        return $strings;
    }

    private static function string(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }
}
