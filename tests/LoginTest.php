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

final class LoginTest extends TestCase
{
    private const ISSUER = 'https://id.example.com';
    private const CLIENT_ID = 'testclient';
    private const ZITADEL_SCOPE = 'urn:zitadel:iam:user:resourceowner';
    private const ZITADEL_TENANT = 'urn:zitadel:iam:user:resourceowner:id';
    private const ZITADEL_ROLES = 'urn:zitadel:iam:org:project:roles';

    private FakeIdp $idp;
    private InMemoryTransactionStore $transactions;
    private InMemorySessionStore $sessions;

    protected function setUp(): void
    {
        $this->idp = new FakeIdp(self::ISSUER);
        $this->transactions = new InMemoryTransactionStore();
        $this->sessions = new InMemorySessionStore();
    }

    public function testRequestsOnlyTheBaseScopesByDefault(): void
    {
        self::assertSame('openid profile email', $this->query($this->adapter()->beginLogin())['scope']);
    }

    public function testRequestsExtraScopesAfterTheBaseScopes(): void
    {
        $url = $this->adapter([self::ZITADEL_SCOPE, 'email'])->beginLogin();

        self::assertSame('openid profile email ' . self::ZITADEL_SCOPE, $this->query($url)['scope']);
    }

    public function testFromEnvCarriesExtraScopes(): void
    {
        $config = AdapterConfig::fromEnv([
            'OIDC_ISSUER' => self::ISSUER,
            'OIDC_CLIENT_ID' => self::CLIENT_ID,
            'OIDC_CLIENT_SECRET' => 'secret',
            'OIDC_REDIRECT_URI' => 'https://app.example.com/callback',
        ], [self::ZITADEL_SCOPE]);

        self::assertSame([self::ZITADEL_SCOPE], $config->extraScopes);
    }

    public function testFillsClaimsMissingFromTheIdTokenFromUserInfo(): void
    {
        $this->idp->userInfo = [
            'sub' => '263',
            'email' => 'alice@example.com',
            'email_verified' => true,
            'preferred_username' => 'alice',
            self::ZITADEL_TENANT => 'customer-a',
            self::ZITADEL_ROLES => ['app:admin' => ['1234' => 'customer-a.example.com']],
        ];

        $result = $this->login(['sub' => '263']);

        self::assertInstanceOf(LoginSucceeded::class, $result);
        self::assertSame('alice@example.com', $result->principal->email);
        self::assertTrue($result->principal->emailVerified);
        self::assertSame('alice', $result->principal->username);
        self::assertSame('customer-a', $result->principal->tenant);
        self::assertSame(['app:admin'], $result->principal->roles);
        self::assertSame(['Bearer access-token'], $this->idp->userInfoAuthorization);
    }

    public function testIdTokenClaimsWinOverUserInfo(): void
    {
        $this->idp->userInfo = ['sub' => '263', 'email' => 'userinfo@example.com', self::ZITADEL_TENANT => 'userinfo-tenant'];

        $result = $this->login(['sub' => '263', 'email' => 'idtoken@example.com', self::ZITADEL_TENANT => 'idtoken-tenant']);

        self::assertInstanceOf(LoginSucceeded::class, $result);
        self::assertSame('idtoken@example.com', $result->principal->email);
        self::assertSame('idtoken-tenant', $result->principal->tenant);
    }

    public function testIgnoresUserInfoForAnotherSubject(): void
    {
        $this->idp->userInfo = ['sub' => 'someone-else', self::ZITADEL_TENANT => 'customer-a'];

        $result = $this->login(['sub' => '263']);

        self::assertInstanceOf(AuthFailed::class, $result);
        self::assertSame(AuthFailureReason::Tenant, $result->reason);
        self::assertSame(0, $this->sessions->count());
    }

    public function testLoginStillWorksWhenUserInfoIsUnavailable(): void
    {
        $result = $this->login(['sub' => '263', self::ZITADEL_TENANT => 'customer-a']);

        self::assertInstanceOf(LoginSucceeded::class, $result);
        self::assertSame('customer-a', $result->principal->tenant);
        self::assertSame('', $result->principal->email);
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function login(array $claims): LoginSucceeded|AuthFailed
    {
        $adapter = $this->adapter([self::ZITADEL_SCOPE]);
        $state = $this->query($adapter->beginLogin())['state'];
        $transaction = $this->transactions->peek($state);
        self::assertNotNull($transaction);
        $this->idp->nextIdTokenClaims = $claims + [
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'iat' => time(),
            'exp' => time() + 300,
            'nonce' => $transaction->nonce,
        ];

        return $adapter->completeLogin(['state' => $state, 'code' => 'code']);
    }

    /**
     * @param list<string> $extraScopes
     */
    private function adapter(array $extraScopes = []): AuthAdapter
    {
        $config = new AdapterConfig(
            issuer: self::ISSUER,
            clientId: self::CLIENT_ID,
            clientSecret: 'secret',
            redirectUri: 'https://app.example.com/callback',
            extraScopes: $extraScopes,
        );
        $factory = new Psr17Factory();

        return new AuthAdapter($config, new Discovery($this->idp, $factory, $factory, $config), $this->transactions, $this->sessions);
    }

    /**
     * @return array<string, string>
     */
    private function query(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $strings = [];
        foreach ($query as $key => $value) {
            if (is_string($value)) {
                $strings[(string) $key] = $value;
            }
        }

        return $strings;
    }
}
