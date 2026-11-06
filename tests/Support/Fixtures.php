<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests\Support;

use RuntimeException;

final class Fixtures
{
    private const PATH = __DIR__ . '/../../contract/fixtures/cases.json';

    public readonly string $issuer;

    public readonly string $audience;

    public readonly string $nonce;

    public readonly int $now;

    /** @var list<array<string, mixed>> */
    public readonly array $cases;

    public function __construct()
    {
        $fixtures = json_decode((string) file_get_contents(self::PATH), true, 512, JSON_THROW_ON_ERROR);
        $context = self::map(self::map($fixtures)['validation_context']);
        $this->issuer = self::string($context['expected_issuer']);
        $this->audience = self::string($context['expected_audience']);
        $this->nonce = self::string($context['expected_nonce']);
        $this->now = self::int($context['now']);
        $cases = [];
        foreach (self::list(self::map($fixtures)['cases']) as $case) {
            $cases[] = self::map($case);
        }
        $this->cases = $cases;
    }

    /**
     * @return array<string, mixed>
     */
    public static function map(mixed $value): array
    {
        if (!is_array($value)) {
            throw new RuntimeException('Fixture value is not an object');
        }
        $map = [];
        foreach ($value as $key => $item) {
            $map[self::string($key)] = $item;
        }

        return $map;
    }

    /**
     * @return list<mixed>
     */
    public static function list(mixed $value): array
    {
        if (!is_array($value) || !array_is_list($value)) {
            throw new RuntimeException('Fixture value is not a list');
        }

        return $value;
    }

    public static function string(mixed $value): string
    {
        if (!is_string($value)) {
            throw new RuntimeException('Fixture value is not a string');
        }

        return $value;
    }

    public static function int(mixed $value): int
    {
        if (!is_int($value)) {
            throw new RuntimeException('Fixture value is not an integer');
        }

        return $value;
    }

    public static function bool(mixed $value): bool
    {
        if (!is_bool($value)) {
            throw new RuntimeException('Fixture value is not a boolean');
        }

        return $value;
    }

    /**
     * @return list<string>
     */
    public static function strings(mixed $value): array
    {
        $strings = [];
        foreach (self::list($value) as $item) {
            $strings[] = self::string($item);
        }

        return $strings;
    }
}
