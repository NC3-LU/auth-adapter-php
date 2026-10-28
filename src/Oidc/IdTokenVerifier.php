<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Oidc;

use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Nc3\AuthAdapter\AdapterConfig;
use Nc3\AuthAdapter\AuthFailureReason;
use RuntimeException;
use Throwable;

final readonly class IdTokenVerifier
{
    private const BACK_CHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    public function __construct(
        private Discovery $discovery,
        private AdapterConfig $config,
    ) {
    }

    /**
     * @return array<mixed>|AuthFailureReason
     */
    public function verify(string $idToken, string $expectedNonce): array|AuthFailureReason
    {
        $claims = $this->decode($idToken);
        if ($claims instanceof AuthFailureReason) {
            return $claims;
        }
        if (!is_int($claims['exp'] ?? null) || !is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            return AuthFailureReason::Signature;
        }
        if (!is_string($claims['nonce'] ?? null) || !hash_equals($expectedNonce, $claims['nonce'])) {
            return AuthFailureReason::Nonce;
        }

        return $claims;
    }

    /**
     * @return array<mixed>
     */
    public function verifyLogoutToken(string $logoutToken): array
    {
        $claims = $this->decode($logoutToken);
        if ($claims instanceof AuthFailureReason) {
            throw new RuntimeException('Logout token rejected: ' . $claims->value);
        }
        if (array_key_exists('nonce', $claims)) {
            throw new RuntimeException('Logout token must not contain a nonce');
        }
        if (!is_int($claims['iat'] ?? null)) {
            throw new RuntimeException('Logout token is missing iat');
        }
        $events = $claims['events'] ?? null;
        if (!is_array($events) || !array_key_exists(self::BACK_CHANNEL_LOGOUT_EVENT, $events)) {
            throw new RuntimeException('Logout token does not declare a back-channel logout event');
        }
        $sub = $claims['sub'] ?? '';
        $sid = $claims['sid'] ?? '';
        if ((!is_string($sub) || $sub === '') && (!is_string($sid) || $sid === '')) {
            throw new RuntimeException('Logout token must carry sub or sid');
        }

        return $claims;
    }

    /**
     * @return array<mixed>|AuthFailureReason
     */
    private function decode(string $token): array|AuthFailureReason
    {
        try {
            $jwks = $this->discovery->jwks();
        } catch (Throwable) {
            return AuthFailureReason::IdpUnreachable;
        }
        try {
            $keys = JWK::parseKeySet($jwks, 'RS256');
            $claims = json_decode(json_encode(JWT::decode($token, $keys), JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);
        } catch (ExpiredException) {
            return AuthFailureReason::Expired;
        } catch (Throwable) {
            return AuthFailureReason::Signature;
        }
        if (!is_array($claims)) {
            return AuthFailureReason::Signature;
        }

        $issuer = $claims['iss'] ?? '';
        if (!is_string($issuer) || rtrim($issuer, '/') !== rtrim($this->config->issuer, '/')) {
            return AuthFailureReason::Signature;
        }

        $audience = $claims['aud'] ?? [];
        $audience = is_string($audience) ? [$audience] : $audience;
        if (!is_array($audience) || !in_array($this->config->clientId, $audience, true)) {
            return AuthFailureReason::Audience;
        }
        if (isset($claims['azp']) && $claims['azp'] !== $this->config->clientId) {
            return AuthFailureReason::Audience;
        }

        return $claims;
    }
}
