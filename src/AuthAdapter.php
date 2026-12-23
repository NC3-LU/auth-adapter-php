<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

use Nc3\AuthAdapter\Oidc\Discovery;
use Nc3\AuthAdapter\Oidc\IdTokenVerifier;
use Nc3\AuthAdapter\Oidc\Pkce;
use Nc3\AuthAdapter\Session\LoginTransaction;
use Nc3\AuthAdapter\Session\NewSession;
use Nc3\AuthAdapter\Session\SessionStoreInterface;
use Nc3\AuthAdapter\Session\TransactionStoreInterface;
use RuntimeException;
use Throwable;

final class AuthAdapter implements AuthAdapterInterface
{
    private const LOGIN_TRANSACTION_TTL_SECONDS = 600;
    private const BASE_SCOPES = ['openid', 'profile', 'email'];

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
            'scope' => implode(' ', array_unique([...self::BASE_SCOPES, ...$this->config->extraScopes])),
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

    /**
     * @param array<string, string> $callbackParams
     */
    public function completeLogin(array $callbackParams): LoginSucceeded|AuthFailed
    {
        $state = $callbackParams['state'] ?? '';
        $code = $callbackParams['code'] ?? '';
        if ($state === '') {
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
        if (!is_string($idToken) || $idToken === '') {
            return new AuthFailed(AuthFailureReason::Signature);
        }

        $claims = $this->verifier->verify($idToken, $transaction->nonce);
        if ($claims instanceof AuthFailureReason) {
            return new AuthFailed($claims);
        }
        $sid = $claims['sid'] ?? null;
        $sub = $claims['sub'] ?? null;
        if (is_string($sub)) {
            // ID token claims win. UserInfo only fills in what the ID token leaves out.
            $claims += $this->userInfoClaims($tokens['access_token'] ?? null, $sub);
        }
        $principal = Claims::normalize($claims, $this->config);
        if ($principal instanceof AuthFailureReason) {
            return new AuthFailed($principal);
        }

        $session = $this->sessions->create(new NewSession(
            principal: $principal,
            sub: $principal->userId,
            sid: is_string($sid) ? $sid : null,
            idToken: $idToken,
        ), $this->config->sessionTtlSeconds);

        return new LoginSucceeded(
            principal: $principal,
            sessionId: $session->sessionId,
            returnTo: $transaction->returnTo,
        );
    }

    public function beginLogout(?string $sessionId = null): string
    {
        $parameters = [];
        if ($sessionId !== null && $sessionId !== '') {
            $session = $this->sessions->get($sessionId);
            if ($session !== null) {
                $parameters['id_token_hint'] = $session->idToken;
            }
            $this->sessions->delete($sessionId);
        }
        if ($this->config->postLogoutRedirectUri !== null) {
            $parameters['post_logout_redirect_uri'] = $this->config->postLogoutRedirectUri;
        }

        $url = $this->discovery->endSessionEndpoint();

        return $parameters === [] ? $url : $url . '?' . http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
    }

    public function backChannelLogout(string $logoutToken): void
    {
        $claims = $this->verifier->verifyLogoutToken($logoutToken);
        $sub = $claims['sub'] ?? null;
        if (!is_string($sub) || $sub === '') {
            throw new RuntimeException('Logout token must carry sub');
        }
        $sid = $claims['sid'] ?? null;
        $this->sessions->deleteBySubject($sub, is_string($sid) && $sid !== '' ? $sid : null);
    }

    public function getPrincipal(?string $sessionId = null): ?Principal
    {
        if ($sessionId === null || $sessionId === '') {
            return null;
        }
        $session = $this->sessions->get($sessionId);
        if ($session === null) {
            return null;
        }
        if ($session->expiresAt <= time()) {
            $this->sessions->delete($sessionId);

            return null;
        }
        $this->sessions->touch($sessionId, $this->config->sessionTtlSeconds);

        return $session->principal;
    }

    public function hasRole(Principal $principal, string $role): bool
    {
        return in_array($role, $principal->roles, true);
    }

    /**
     * @return array<mixed>
     */
    private function userInfoClaims(mixed $accessToken, string $sub): array
    {
        if (!is_string($accessToken) || $accessToken === '') {
            return [];
        }
        try {
            $userInfo = $this->discovery->userInfo($accessToken);
        } catch (Throwable) {
            return [];
        }

        return ($userInfo['sub'] ?? null) === $sub ? $userInfo : [];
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
