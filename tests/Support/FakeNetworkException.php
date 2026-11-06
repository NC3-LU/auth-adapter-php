<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests\Support;

use Psr\Http\Client\ClientExceptionInterface;
use RuntimeException;

final class FakeNetworkException extends RuntimeException implements ClientExceptionInterface
{
}
