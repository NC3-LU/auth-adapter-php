<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Session;

interface TransactionStoreInterface
{
    public function put(LoginTransaction $transaction): void;

    public function take(string $state): ?LoginTransaction;
}
