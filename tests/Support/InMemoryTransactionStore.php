<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests\Support;

use Nc3\AuthAdapter\Session\LoginTransaction;
use Nc3\AuthAdapter\Session\TransactionStoreInterface;

final class InMemoryTransactionStore implements TransactionStoreInterface
{
    /** @var array<string, LoginTransaction> */
    private array $transactions = [];

    public function put(LoginTransaction $transaction): void
    {
        $this->transactions[$transaction->state] = $transaction;
    }

    public function take(string $state): ?LoginTransaction
    {
        $transaction = $this->transactions[$state] ?? null;
        unset($this->transactions[$state]);

        return $transaction;
    }

    public function peek(string $state): ?LoginTransaction
    {
        return $this->transactions[$state] ?? null;
    }
}
