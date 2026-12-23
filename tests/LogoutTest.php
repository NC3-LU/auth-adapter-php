<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests;

use Nc3\AuthAdapter\AdapterConfig;
use Nc3\AuthAdapter\AuthAdapter;
use Nc3\AuthAdapter\AuthFailed;
use Nc3\AuthAdapter\AuthFailureReason;
use Nc3\AuthAdapter\LoginSucceeded;
use Nc3\AuthAdapter\Oidc\Discovery;
use Nc3\AuthAdapter\Tests\Support\FakeIdp;
use Nc3\AuthAdapter\Tests\Support\InMemorySessionStore;
use Nc3\AuthAdapter\Tests\Support\InMemoryTransactionStore;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class LogoutTest extends TestCase
{
    private const ISSUER = 'https://id.example.com';
    private const CLIENT_ID = 'testclient';
    private const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    private FakeIdp $idp;
    private InMemoryTransactionStore $transactions;
    private InMemorySessionStore $sessions;
    private AuthAdapter $adapter;

    protected function setUp(): void
    {
        $this->idp = new FakeIdp(self::ISSUER);
        $this->transactions = new InMemoryTransactionStore();
        $this->sessions = new InMemorySessionStore();
        $config = new AdapterConfig(
            issuer: self::ISSUER,
            clientId: self::CLIENT_ID,
            clientSecret: 'secret',
            redirectUri: 'https://app.example.com/callback',
            postLogoutRedirectUri: 'https://app.example.com/',
        );
        $factory = new Psr17Factory();
        $this->adapter = new AuthAdapter($config, new Discovery($this->idp, $factory, $factory, $config), $this->transactions, $this->sessions);
    }

    public function testBeginLogoutDeletesTheSessionAndRedirectsThroughTheIdp(): void
    {
        $login = $this->login(sid: 'idp-session-1');

        $url = $this->adapter->beginLogout($login->sessionId);

        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        self::assertStringStartsWith(self::ISSUER . '/end_session?', $url);
        self::assertSame('https://app.example.com/', $query['post_logout_redirect_uri']);
        self::assertIsString($query['id_token_hint']);
        self::assertSame(0, $this->sessions->count());
        self::assertNull($this->adapter->getPrincipal($login->sessionId));
    }

    public function testBeginLogoutWithoutASessionStillRedirectsThroughTheIdp(): void
    {
        $url = $this->adapter->beginLogout('unknown');

        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        self::assertArrayNotHasKey('id_token_hint', $query);
        self::assertSame('https://app.example.com/', $query['post_logout_redirect_uri']);
    }

    public function testBackChannelLogoutWithSidEndsOnlyThatSession(): void
    {
        $first = $this->login(sid: 'idp-session-1');
        $second = $this->login(sid: 'idp-session-2');

        $this->adapter->backChannelLogout($this->logoutToken(['sub' => '263', 'sid' => 'idp-session-1']));

        self::assertNull($this->adapter->getPrincipal($first->sessionId));
        self::assertNotNull($this->adapter->getPrincipal($second->sessionId));
    }

    public function testBackChannelLogoutWithoutSidEndsEverySessionOfTheUser(): void
    {
        $first = $this->login(sid: 'idp-session-1');
        $second = $this->login(sid: 'idp-session-2');

        $this->adapter->backChannelLogout($this->logoutToken(['sub' => '263']));

        self::assertNull($this->adapter->getPrincipal($first->sessionId));
        self::assertNull($this->adapter->getPrincipal($second->sessionId));
    }

    public function testBackChannelLogoutRejectsAnIdTokenReplayedAsLogoutToken(): void
    {
        $login = $this->login(sid: 'idp-session-1');
        $idToken = $this->idp->sign($this->idTokenClaims('idp-session-1', 'any-nonce'));

        $this->expectException(RuntimeException::class);
        try {
            $this->adapter->backChannelLogout($idToken);
        } finally {
            self::assertNotNull($this->adapter->getPrincipal($login->sessionId));
        }
    }

    public function testBackChannelLogoutRejectsATokenThatNamesOnlyASid(): void
    {
        $login = $this->login('idp-session-1');

        try {
            $this->adapter->backChannelLogout($this->logoutToken(['sid' => 'idp-session-1']));
            self::fail('A logout token without sub must be rejected.');
        } catch (RuntimeException $e) {
            self::assertSame('Logout token must carry sub', $e->getMessage());
        }
        self::assertNotNull($this->adapter->getPrincipal($login->sessionId));
    }

    public function testBackChannelLogoutRejectsATokenForAnotherAudience(): void
    {
        $this->expectException(RuntimeException::class);
        $this->adapter->backChannelLogout($this->logoutToken(['sub' => '263', 'aud' => 'someotherclient']));
    }

    public function testBackChannelLogoutRejectsATokenWithoutTheLogoutEvent(): void
    {
        $this->expectException(RuntimeException::class);
        $this->adapter->backChannelLogout($this->logoutToken(['sub' => '263', 'events' => []]));
    }

    public function testCompleteLoginFailsClosedWhenTheIdpIsUnreachable(): void
    {
        $state = $this->state($this->adapter->beginLogin());
        $this->idp->unreachable = true;

        $result = $this->adapter->completeLogin(['state' => $state, 'code' => 'code']);

        self::assertInstanceOf(AuthFailed::class, $result);
        self::assertSame(AuthFailureReason::IdpUnreachable, $result->reason);
        self::assertSame(0, $this->sessions->count());
    }

    private function login(string $sid): LoginSucceeded
    {
        $state = $this->state($this->adapter->beginLogin());
        $transaction = $this->transactions->peek($state);
        self::assertNotNull($transaction);
        $this->idp->nextIdTokenClaims = $this->idTokenClaims($sid, $transaction->nonce);

        $result = $this->adapter->completeLogin(['state' => $state, 'code' => 'code']);
        self::assertInstanceOf(LoginSucceeded::class, $result);

        return $result;
    }

    private function state(string $authorizeUrl): string
    {
        parse_str((string) parse_url($authorizeUrl, PHP_URL_QUERY), $query);
        $state = $query['state'] ?? null;
        self::assertIsString($state);

        return $state;
    }

    /**
     * @return array<string, mixed>
     */
    private function idTokenClaims(string $sid, string $nonce): array
    {
        return [
            'iss' => self::ISSUER,
            'sub' => '263',
            'aud' => self::CLIENT_ID,
            'exp' => time() + 300,
            'iat' => time(),
            'nonce' => $nonce,
            'sid' => $sid,
            'email' => 'analyst@customer-a.example',
            'email_verified' => true,
            'preferred_username' => 'analyst',
            'https://nc3.lu/tenant' => 'customer-a',
            'https://nc3.lu/roles' => ['app-a:analyst'],
        ];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function logoutToken(array $overrides): string
    {
        return $this->idp->sign($overrides + [
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'iat' => time(),
            'jti' => bin2hex(random_bytes(8)),
            'events' => [self::LOGOUT_EVENT => (object) []],
        ]);
    }
}
