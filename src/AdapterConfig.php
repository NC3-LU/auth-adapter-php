<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

use InvalidArgumentException;

final class AdapterConfig
{
    public function __construct(
        public readonly string $issuer,
        public readonly string $clientId,
        public readonly string $clientSecret,
        public readonly string $redirectUri,
        public readonly int $sessionTtlSeconds = 1200,
        public readonly string $tenantClaim = 'https://nc3.lu/tenant',
        public readonly string $rolesClaim = 'https://nc3.lu/roles',
    ) {
    }

    public static function fromEnv(array $env): self
    {
        $values = [];
        $missing = [];
        foreach (['OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET', 'OIDC_REDIRECT_URI'] as $name) {
            $value = trim($env[$name] ?? '');
            if ($value === '') {
                $missing[] = $name;
            }
            $values[$name] = $value;
        }
        if ($missing !== []) {
            throw new InvalidArgumentException('Missing required configuration: ' . implode(', ', $missing));
        }

        $ttl = trim($env['SESSION_TTL_SECONDS'] ?? '');
        if ($ttl !== '' && (!ctype_digit($ttl) || (int) $ttl <= 0)) {
            throw new InvalidArgumentException('SESSION_TTL_SECONDS must be a positive whole number of seconds');
        }

        return new self(
            issuer: $values['OIDC_ISSUER'],
            clientId: $values['OIDC_CLIENT_ID'],
            clientSecret: $values['OIDC_CLIENT_SECRET'],
            redirectUri: $values['OIDC_REDIRECT_URI'],
            sessionTtlSeconds: $ttl === '' ? 1200 : (int) $ttl,
        );
    }
}
