<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Oidc;

use Nc3\AuthAdapter\AdapterConfig;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use RuntimeException;

final class Discovery
{
    /** @var array<mixed>|null */
    private ?array $document = null;

    public function __construct(
        private readonly ClientInterface $httpClient,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly StreamFactoryInterface $streamFactory,
        private readonly AdapterConfig $config,
    ) {
    }

    public function authorizationEndpoint(): string
    {
        return $this->field('authorization_endpoint');
    }

    public function endSessionEndpoint(): string
    {
        return $this->field('end_session_endpoint');
    }

    /**
     * @return array<mixed>
     */
    public function exchangeCode(string $code, string $codeVerifier): array
    {
        $body = http_build_query([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->config->redirectUri,
            'code_verifier' => $codeVerifier,
        ], '', '&', PHP_QUERY_RFC3986);
        $credentials = base64_encode(rawurlencode($this->config->clientId) . ':' . rawurlencode($this->config->clientSecret));
        $request = $this->requestFactory->createRequest('POST', $this->field('token_endpoint'))
            ->withHeader('Authorization', 'Basic ' . $credentials)
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody($this->streamFactory->createStream($body));

        return $this->sendJson($request, 'Token exchange');
    }

    /**
     * @return array<mixed>
     */
    public function jwks(): array
    {
        return $this->sendJson($this->requestFactory->createRequest('GET', $this->field('jwks_uri')), 'JWKS');
    }

    /**
     * @return array<mixed>
     */
    public function userInfo(#[\SensitiveParameter] string $accessToken): array
    {
        $request = $this->requestFactory->createRequest('GET', $this->field('userinfo_endpoint'))
            ->withHeader('Authorization', 'Bearer ' . $accessToken);

        return $this->sendJson($request, 'UserInfo');
    }

    private function field(string $name): string
    {
        $this->document ??= $this->fetch();
        $value = $this->document[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new RuntimeException(sprintf('Discovery document is missing "%s"', $name));
        }

        return $value;
    }

    /**
     * @return array<mixed>
     */
    private function fetch(): array
    {
        $url = rtrim($this->config->issuer, '/') . '/.well-known/openid-configuration';
        $document = $this->sendJson($this->requestFactory->createRequest('GET', $url), 'Discovery');

        $issuer = $document['issuer'] ?? '';
        if (!is_string($issuer) || rtrim($issuer, '/') !== rtrim($this->config->issuer, '/')) {
            throw new RuntimeException('Discovery issuer does not match configured issuer ' . $this->config->issuer);
        }

        return $document;
    }

    /**
     * @return array<mixed>
     */
    private function sendJson(RequestInterface $request, string $what): array
    {
        $response = $this->httpClient->sendRequest($request->withHeader('Accept', 'application/json'));
        if ($response->getStatusCode() !== 200) {
            throw new RuntimeException(sprintf('%s returned HTTP %d', $what, $response->getStatusCode()));
        }
        $decoded = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException($what . ' returned a non-object JSON body');
        }

        return $decoded;
    }
}
