<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

use LogicException;
use Nc3\AuthAdapter\Oidc\Discovery;
use Nc3\AuthAdapter\Oidc\Pkce;
use Nc3\AuthAdapter\Session\LoginTransaction;
use Nc3\AuthAdapter\Session\TransactionStoreInterface;

final class AuthAdapter implements AuthAdapterInterface
{
    private const LOGIN_TRANSACTION_TTL_SECONDS = 600;
    private const SCOPE = 'openid profile email';

    public function __construct(
        private readonly AdapterConfig $config,
        private readonly Discovery $discovery,
        private readonly TransactionStoreInterface $transactions,
    ) {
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
        throw new LogicException('Not implemented yet');
    }

    public function beginLogout(?string $sessionId = null): LogoutRedirect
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
