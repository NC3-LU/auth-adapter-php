<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests;

use Nc3\AuthAdapter\AdapterConfig;
use Nc3\AuthAdapter\AuthFailureReason;
use Nc3\AuthAdapter\Claims;
use Nc3\AuthAdapter\Principal;
use PHPUnit\Framework\TestCase;

final class ClaimsTest extends TestCase
{
    private const TENANT = 'https://test.example.com/tenant';
    private const ROLES = 'https://test.example.com/roles';
    private const ZITADEL_TENANT = 'urn:zitadel:iam:user:resourceowner:id';
    private const ZITADEL_ROLES = 'urn:zitadel:iam:org:project:roles';

    public function testReadsZitadelNativeClaimsWhenTheMappedOnesAreAbsent(): void
    {
        $principal = $this->normalize([
            'sub' => '263487561918744497',
            'preferred_username' => 'analyst',
            self::ZITADEL_TENANT => 'customer-a',
            self::ZITADEL_ROLES => [
                'monarc:analyst' => ['1234' => 'customer-a.id.example.com'],
                'serima:viewer' => ['1234' => 'customer-a.id.example.com'],
            ],
        ]);

        self::assertInstanceOf(Principal::class, $principal);
        self::assertSame('customer-a', $principal->tenant);
        self::assertSame(['monarc:analyst', 'serima:viewer'], $principal->roles);
    }

    public function testMappedClaimsWinOverZitadelNativeClaims(): void
    {
        $principal = $this->normalize([
            'sub' => 'u',
            self::TENANT => 'mapped-tenant',
            self::ROLES => ['app:mapped'],
            self::ZITADEL_TENANT => 'native-tenant',
            self::ZITADEL_ROLES => ['app:native' => ['1' => 'x']],
        ]);

        self::assertInstanceOf(Principal::class, $principal);
        self::assertSame('mapped-tenant', $principal->tenant);
        self::assertSame(['app:mapped'], $principal->roles);
    }

    public function testKeepsNumericZitadelRoleKeysAsStrings(): void
    {
        $principal = $this->normalize([
            'sub' => 'u',
            self::ZITADEL_TENANT => 'customer-a',
            self::ZITADEL_ROLES => ['app:admin' => ['1' => 'x'], '42' => ['1' => 'x']],
        ]);

        self::assertInstanceOf(Principal::class, $principal);
        self::assertSame(['app:admin', '42'], $principal->roles);
    }

    public function testRejectsATokenWithNoTenantInEitherClaim(): void
    {
        self::assertSame(AuthFailureReason::Tenant, $this->normalize(['sub' => 'u', self::ROLES => ['app:admin']]));
        self::assertSame(AuthFailureReason::Tenant, $this->normalize(['sub' => 'u', self::ZITADEL_TENANT => '   ']));
    }

    public function testTreatsAbsentRolesAsNoRoles(): void
    {
        $principal = $this->normalize(['sub' => 'u', self::ZITADEL_TENANT => 'customer-a']);

        self::assertInstanceOf(Principal::class, $principal);
        self::assertSame([], $principal->roles);
    }

    /**
     * @param array<mixed> $raw
     */
    private function normalize(array $raw): Principal|AuthFailureReason
    {
        return Claims::normalize($raw, new AdapterConfig(
            issuer: 'https://id.example.com',
            clientId: 'testclient',
            clientSecret: 'secret',
            redirectUri: 'https://app.example.com/callback',
            tenantClaim: self::TENANT,
            rolesClaim: self::ROLES,
        ));
    }
}
