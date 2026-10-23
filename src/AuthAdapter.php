<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

use LogicException;
use Nc3\AuthAdapter\Oidc\Discovery;
use Nc3\AuthAdapter\Oidc\IdTokenVerifier;
use Nc3\AuthAdapter\Oidc\Pkce;
use Nc3\AuthAdapter\Session\LoginTransaction;
use Nc3\AuthAdapter\Session\NewSession;
use Nc3\AuthAdapter\Session\SessionStoreInterface;
use Nc3\AuthAdapter\Session\TransactionStoreInterface;
use Throwable;

final class AuthAdapter implements AuthAdapterInterface
{
    private const LOGIN_TRANSACTION_TTL_SECONDS = 600;
    private const SCOPE = 'openid profile email';

    private readonly IdTokenVerifier $verifier;

    public function __construct(
        private readonly AdapterConfig $config,
        private readonly Discovery $discovery,
        private readonly TransactionStoreInterface $transactions,
        private readonly SessionStoreInterface $sessions,
    ) {
        $this->verifier = new IdTokenVerifier($discovery, $config);
    }

    public function beginLogin(?string $returnTo = null): string
    {
        $codeVerifier = Pkce::randomToken();
        $state = Pkce::randomToken();
        $nonce = Pkce::randomToken();

        $url = $this->discovery->authorizationEndpoint() . '?' . http_build_query([
            'client_id' => $this->config->clientId,
            'redirect_uri' => $this->config->redirectUri,
            'response_type' => 'code',
            'scope' => self::SCOPE,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => Pkce::challenge($codeVerifier),
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        $this->transactions->put(new LoginTransaction(
            state: $state,
            nonce: $nonce,
            codeVerifier: $codeVerifier,
            returnTo: self::sanitizeReturnTo($returnTo),
            expiresAt: time() + self::LOGIN_TRANSACTION_TTL_SECONDS,
        ));

        return $url;
    }

    public function completeLogin(array $callbackParams): LoginSucceeded|AuthFailed
    {
        $state = $callbackParams['state'] ?? '';
        $code = $callbackParams['code'] ?? '';
        if (!is_string($state) || $state === '' || !is_string($code)) {
            return new AuthFailed(AuthFailureReason::Nonce);
        }
        $transaction = $this->transactions->take($state);
        if ($transaction === null || $transaction->expiresAt <= time()) {
            return new AuthFailed(AuthFailureReason::Nonce);
        }
        if ($code === '') {
            return new AuthFailed(AuthFailureReason::Signature);
        }

        try {
            $tokens = $this->discovery->exchangeCode($code, $transaction->codeVerifier);
        } catch (Throwable) {
            return new AuthFailed(AuthFailureReason::IdpUnreachable);
        }
        $idToken = $tokens['id_token'] ?? '';
        $accessToken = $tokens['access_token'] ?? '';
        if (!is_string($idToken) || $idToken === '' || !is_string($accessToken) || $accessToken === '') {
            return new AuthFailed(AuthFailureReason::Signature);
        }

        $claims = $this->verifier->verify($idToken, $transaction->nonce);
        if ($claims instanceof AuthFailureReason) {
            return new AuthFailed($claims);
        }
        $principal = Claims::normalize($claims, $this->config);
        if ($principal instanceof AuthFailureReason) {
            return new AuthFailed($principal);
        }

        $refreshToken = $tokens['refresh_token'] ?? null;
        $sid = $claims['sid'] ?? null;
        $session = $this->sessions->create(new NewSession(
            principal: $principal,
            sub: $principal->userId,
            sid: is_string($sid) ? $sid : null,
            idToken: $idToken,
            accessToken: $accessToken,
            refreshToken: is_string($refreshToken) ? $refreshToken : null,
        ), $this->config->sessionTtlSeconds);

        return new LoginSucceeded(
            principal: $principal,
            sessionId: $session->sessionId,
            returnTo: $transaction->returnTo,
        );
    }

    public function beginLogout(?string $sessionId = null): string
    {
        throw new LogicException('Not implemented yet');
    }

    public function backChannelLogout(string $logoutToken): void
    {
        throw new LogicException('Not implemented yet');
    }

    public function getPrincipal(?string $sessionId = null): ?Principal
    {
        throw new LogicException('Not implemented yet');
    }

    public function hasRole(Principal $principal, string $role): bool
    {
        throw new LogicException('Not implemented yet');
    }

    private static function sanitizeReturnTo(?string $returnTo): string
    {
        if ($returnTo === null || $returnTo === '' || !str_starts_with($returnTo, '/')) {
            return '/';
        }
        if (str_starts_with($returnTo, '//') || str_starts_with($returnTo, '/\\')) {
            return '/';
        }

        return $returnTo;
    }
}
