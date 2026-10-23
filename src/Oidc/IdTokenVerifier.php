<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Oidc;

use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Nc3\AuthAdapter\AdapterConfig;
use Nc3\AuthAdapter\AuthFailureReason;
use Psr\Http\Client\ClientExceptionInterface;
use RuntimeException;
use Throwable;

final readonly class IdTokenVerifier
{
    public function __construct(
        private Discovery $discovery,
        private AdapterConfig $config,
    ) {
    }

    public function verify(string $idToken, string $expectedNonce): array|AuthFailureReason
    {
        try {
            $keys = JWK::parseKeySet($this->discovery->jwks(), 'RS256');
            $claims = json_decode(json_encode(JWT::decode($idToken, $keys), JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);
        } catch (ClientExceptionInterface | RuntimeException) {
            return AuthFailureReason::IdpUnreachable;
        } catch (ExpiredException) {
            return AuthFailureReason::Expired;
        } catch (Throwable) {
            return AuthFailureReason::Signature;
        }
        if (!is_array($claims) || !is_int($claims['exp'] ?? null) || !is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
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

        if (!is_string($claims['nonce'] ?? null) || !hash_equals($expectedNonce, $claims['nonce'])) {
            return AuthFailureReason::Nonce;
        }

        return $claims;
    }
}
