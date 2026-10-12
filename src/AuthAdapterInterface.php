<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

interface AuthAdapterInterface
{
    public function beginLogin(?string $returnTo = null): string;

    /**
     * @param array<string, string> $callbackParams
     */
    public function completeLogin(array $callbackParams): LoginSucceeded|AuthFailed;

    public function beginLogout(?string $sessionId = null): LogoutRedirect;

    public function backChannelLogout(string $logoutToken): void;

    public function getPrincipal(?string $sessionId = null): ?Principal;

    public function hasRole(Principal $principal, string $role): bool;
}
