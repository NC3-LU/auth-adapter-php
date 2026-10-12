<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Oidc;

final class Pkce
{
    public static function randomToken(): string
    {
        return self::base64Url(random_bytes(32));
    }

    public static function challenge(string $codeVerifier): string
    {
        return self::base64Url(hash('sha256', $codeVerifier, true));
    }

    private static function base64Url(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }
}
