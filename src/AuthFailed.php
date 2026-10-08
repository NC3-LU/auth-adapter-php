<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

final class AuthFailed
{
    public function __construct(
        public readonly AuthFailureReason $reason,
    ) {
    }
}
