<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests;

use Firebase\JWT\JWT;
use Nc3\AuthAdapter\AdapterConfig;
use Nc3\AuthAdapter\AuthAdapter;
use Nc3\AuthAdapter\AuthFailed;
use Nc3\AuthAdapter\LoginSucceeded;
use Nc3\AuthAdapter\Oidc\Discovery;
use Nc3\AuthAdapter\Principal;
use Nc3\AuthAdapter\Tests\Support\FakeIdp;
use Nc3\AuthAdapter\Tests\Support\Fixtures;
use Nc3\AuthAdapter\Tests\Support\InMemorySessionStore;
use Nc3\AuthAdapter\Tests\Support\InMemoryTransactionStore;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ContractTest extends TestCase
{
    private static Fixtures $fixtures;

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function cases(): iterable
    {
        self::$fixtures = new Fixtures();
        foreach (self::$fixtures->cases as $case) {
            yield Fixtures::string($case['id']) => [$case];
        }
    }

    protected function tearDown(): void
    {
        JWT::$timestamp = null;
    }

    /**
     * @param array<string, mixed> $case
     */
    #[DataProvider('cases')]
    public function testCase(array $case): void
    {
        $expect = Fixtures::map($case['expect']);
        if (isset($case['principal'])) {
            $this->assertHasRole(self::principal(Fixtures::map($case['principal'])), Fixtures::map($expect['hasRole']));

            return;
        }

        JWT::$timestamp = self::$fixtures->now;
        $idp = new FakeIdp(self::$fixtures->issuer);
        $transactions = new InMemoryTransactionStore();
        $sessions = new InMemorySessionStore();
        $adapter = self::adapter($idp, $transactions, $sessions);

        parse_str((string) parse_url($adapter->beginLogin(), PHP_URL_QUERY), $query);
        $state = Fixtures::string($query['state'] ?? null);
        $transaction = $transactions->peek($state);
        self::assertNotNull($transaction);

        $claims = Fixtures::map($case['input']);
        if (($claims['nonce'] ?? null) === self::$fixtures->nonce) {
            $claims['nonce'] = $transaction->nonce;
        }
        $idp->nextIdTokenClaims = $claims;

        $result = $adapter->completeLogin(['state' => $state, 'code' => 'code']);
        $description = Fixtures::string($case['description']);

        if ($expect['result'] === 'OK') {
            self::assertInstanceOf(LoginSucceeded::class, $result, $description);
            self::assertEquals(self::principal(Fixtures::map($expect['principal'])), $result->principal);
            self::assertSame(1, $sessions->count());
            self::assertSame($result->principal, $adapter->getPrincipal($result->sessionId));

            return;
        }

        self::assertInstanceOf(AuthFailed::class, $result, $description);
        self::assertSame($expect['reason'], $result->reason->value);
        self::assertSame(0, $sessions->count());
    }

    /**
     * @param array<string, mixed> $expectations
     */
    private function assertHasRole(Principal $principal, array $expectations): void
    {
        $adapter = self::adapter(new FakeIdp(self::$fixtures->issuer), new InMemoryTransactionStore(), new InMemorySessionStore());
        foreach ($expectations as $role => $expected) {
            self::assertSame(Fixtures::bool($expected), $adapter->hasRole($principal, $role), $role);
        }
    }

    /**
     * @param array<string, mixed> $fields
     */
    private static function principal(array $fields): Principal
    {
        return new Principal(
            userId: Fixtures::string($fields['userId']),
            email: Fixtures::string($fields['email']),
            emailVerified: Fixtures::bool($fields['emailVerified']),
            username: Fixtures::string($fields['username']),
            tenant: Fixtures::string($fields['tenant']),
            roles: Fixtures::strings($fields['roles']),
        );
    }

    private static function adapter(FakeIdp $idp, InMemoryTransactionStore $transactions, InMemorySessionStore $sessions): AuthAdapter
    {
        $config = new AdapterConfig(
            issuer: self::$fixtures->issuer,
            clientId: self::$fixtures->audience,
            clientSecret: 'secret',
            redirectUri: 'https://app.example.com/callback',
            tenantClaim: 'https://example.com/tenant',
            rolesClaim: 'https://example.com/roles',
        );
        $factory = new Psr17Factory();

        return new AuthAdapter($config, new Discovery($idp, $factory, $factory, $config), $transactions, $sessions);
    }
}
