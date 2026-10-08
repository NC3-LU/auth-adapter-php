<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests;

use Nc3\AuthAdapter\Principal;
use PHPUnit\Framework\TestCase;

final class PrincipalTest extends TestCase
{
    public function testHoldsTheSixContractFields(): void
    {
        $principal = new Principal(
            userId: 'user-1',
            email: 'alice@example.com',
            emailVerified: true,
            username: 'alice',
            tenant: 'tenant-a',
            roles: ['monarc:admin'],
        );

        self::assertSame('user-1', $principal->userId);
        self::assertSame('alice@example.com', $principal->email);
        self::assertTrue($principal->emailVerified);
        self::assertSame('alice', $principal->username);
        self::assertSame('tenant-a', $principal->tenant);
        self::assertSame(['monarc:admin'], $principal->roles);
    }
}
