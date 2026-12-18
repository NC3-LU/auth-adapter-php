<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests\Support;

use Firebase\JWT\JWT;
use Nyholm\Psr7\Response;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

final class FakeIdp implements ClientInterface
{
    private const KEY_ID = 'test-key';

    private string $privateKey;

    /** @var array<mixed> */
    private array $jwks;

    /** @var array<mixed> */
    public array $nextIdTokenClaims = [];

    /** @var array<mixed>|null */
    public ?array $userInfo = null;

    /** @var list<string> */
    public array $userInfoAuthorization = [];

    public bool $unreachable = false;

    public function __construct(public readonly string $issuer)
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $privateKey = '';
        if ($key === false || !openssl_pkey_export($key, $privateKey)) {
            throw new RuntimeException('Could not generate a test RSA key');
        }
        $this->privateKey = $privateKey;
        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw new RuntimeException('Could not read the test RSA key');
        }
        $this->jwks = ['keys' => [[
            'kty' => 'RSA',
            'kid' => self::KEY_ID,
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => JWT::urlsafeB64Encode($details['rsa']['n']),
            'e' => JWT::urlsafeB64Encode($details['rsa']['e']),
        ]]];
    }

    /**
     * @param array<mixed> $claims
     */
    public function sign(array $claims): string
    {
        return JWT::encode($claims, $this->privateKey, 'RS256', self::KEY_ID);
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        if ($this->unreachable) {
            throw new FakeNetworkException('IdP unreachable');
        }
        if ((string) $request->getUri() === $this->issuer . '/userinfo') {
            $this->userInfoAuthorization[] = $request->getHeaderLine('Authorization');
        }
        $body = match ((string) $request->getUri()) {
            $this->issuer . '/userinfo' => $this->userInfo,
            $this->issuer . '/.well-known/openid-configuration' => [
                'userinfo_endpoint' => $this->issuer . '/userinfo',
                'issuer' => $this->issuer,
                'authorization_endpoint' => $this->issuer . '/authorize',
                'token_endpoint' => $this->issuer . '/token',
                'jwks_uri' => $this->issuer . '/keys',
                'end_session_endpoint' => $this->issuer . '/end_session',
            ],
            $this->issuer . '/keys' => $this->jwks,
            $this->issuer . '/token' => [
                'id_token' => $this->sign($this->nextIdTokenClaims),
                'access_token' => 'access-token',
                'token_type' => 'Bearer',
            ],
            default => null,
        };
        if ($body === null) {
            return new Response(404);
        }

        return new Response(200, ['Content-Type' => 'application/json'], json_encode($body, JSON_THROW_ON_ERROR));
    }
}
