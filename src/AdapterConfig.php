<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

use InvalidArgumentException;

final class AdapterConfig
{
    public function __construct(
        public readonly string $issuer,
        public readonly string $clientId,
        public readonly string $redirectUri,
    ) {
    }

    public static function fromEnv(array $env): self
    {
        $values = [];
        $missing = [];
        foreach (['OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_REDIRECT_URI'] as $name) {
            $value = trim($env[$name] ?? '');
            if ($value === '') {
                $missing[] = $name;
            }
            $values[$name] = $value;
        }
        if ($missing !== []) {
            throw new InvalidArgumentException('Missing required configuration: ' . implode(', ', $missing));
        }

        return new self(
            issuer: $values['OIDC_ISSUER'],
            clientId: $values['OIDC_CLIENT_ID'],
            redirectUri: $values['OIDC_REDIRECT_URI'],
        );
    }
}
