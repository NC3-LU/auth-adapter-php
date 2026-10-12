<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Oidc;

use JsonException;
use RuntimeException;
use Nc3\AuthAdapter\AdapterConfig;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;

final class Discovery
{
    private ?array $document = null;

    public function __construct(
        private readonly ClientInterface $httpClient,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly AdapterConfig $config,
    ) {
    }

    public function authorizationEndpoint(): string
    {
        return $this->field('authorization_endpoint');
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

    private function fetch(): array
    {
        $url = rtrim($this->config->issuer, '/') . '/.well-known/openid-configuration';
        $request = $this->requestFactory->createRequest('GET', $url)->withHeader('Accept', 'application/json');
        try {
            $response = $this->httpClient->sendRequest($request);
        } catch (ClientExceptionInterface $exception) {
            throw new RuntimeException('Discovery request failed: ' . $exception->getMessage(), 0, $exception);
        }
        if ($response->getStatusCode() !== 200) {
            throw new RuntimeException(sprintf('Discovery returned HTTP %d', $response->getStatusCode()));
        }

        try {
            $document = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException('Discovery returned invalid JSON', 0, $exception);
        }
        if (!is_array($document)) {
            throw new RuntimeException('Discovery returned a non-object JSON body');
        }

        $issuer = $document['issuer'] ?? '';
        if (!is_string($issuer) || rtrim($issuer, '/') !== rtrim($this->config->issuer, '/')) {
            throw new RuntimeException('Discovery issuer does not match configured issuer ' . $this->config->issuer);
        }

        return $document;
    }
}
