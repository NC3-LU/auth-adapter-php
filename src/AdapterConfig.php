<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

use InvalidArgumentException;

final readonly class AdapterConfig
{
    /**
     * @param list<string> $extraScopes Scopes requested on top of "openid profile email"
     */
    public function __construct(
        public string $issuer,
        public string $clientId,
        #[\SensitiveParameter]
        public string $clientSecret,
        public string $redirectUri,
        public int $sessionTtlSeconds = 1200,
        public string $tenantClaim = 'https://nc3.lu/tenant',
        public string $rolesClaim = 'https://nc3.lu/roles',
        public ?string $postLogoutRedirectUri = null,
        public array $extraScopes = [],
    ) {
    }

    /**
     * @param array<string, string> $env
     * @param list<string> $extraScopes
     */
    public static function fromEnv(array $env, array $extraScopes = []): self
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
        if (!str_starts_with($values['OIDC_ISSUER'], 'https://')) {
            throw new InvalidArgumentException('OIDC_ISSUER must use https');
        }

        $ttl = trim($env['SESSION_TTL_SECONDS'] ?? '');
        if ($ttl !== '' && (!ctype_digit($ttl) || (int) $ttl <= 0)) {
            throw new InvalidArgumentException('SESSION_TTL_SECONDS must be a positive whole number of seconds');
        }

        $postLogoutRedirectUri = trim($env['OIDC_POST_LOGOUT_REDIRECT_URI'] ?? '');

        return new self(
            issuer: $values['OIDC_ISSUER'],
            clientId: $values['OIDC_CLIENT_ID'],
            clientSecret: $values['OIDC_CLIENT_SECRET'],
            redirectUri: $values['OIDC_REDIRECT_URI'],
            sessionTtlSeconds: $ttl === '' ? 1200 : (int) $ttl,
            postLogoutRedirectUri: $postLogoutRedirectUri === '' ? null : $postLogoutRedirectUri,
            extraScopes: $extraScopes,
        );
    }
}
