<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final readonly class AuthFailed
{
    public function __construct(
        public AuthFailureReason $reason,
    ) {
    }
}
