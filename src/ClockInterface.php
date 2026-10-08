<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

interface ClockInterface
{
    public function now(): int;
}
