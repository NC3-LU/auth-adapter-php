<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Tests\Support;

use Nc3\AuthAdapter\Session\NewSession;
use Nc3\AuthAdapter\Session\SessionRecord;
use Nc3\AuthAdapter\Session\SessionStoreInterface;

final class InMemorySessionStore implements SessionStoreInterface
{
    /** @var array<string, SessionRecord> */
    private array $sessions = [];

    public function create(NewSession $session, int $ttlSeconds): SessionRecord
    {
        $record = new SessionRecord(
            sessionId: bin2hex(random_bytes(16)),
            principal: $session->principal,
            sub: $session->sub,
            sid: $session->sid,
            idToken: $session->idToken,
            expiresAt: time() + $ttlSeconds,
        );
        $this->sessions[$record->sessionId] = $record;

        return $record;
    }

    public function get(string $sessionId): ?SessionRecord
    {
        return $this->sessions[$sessionId] ?? null;
    }

    public function touch(string $sessionId, int $ttlSeconds): void
    {
        $record = $this->sessions[$sessionId] ?? null;
        if ($record === null) {
            return;
        }
        $this->sessions[$sessionId] = new SessionRecord(
            $record->sessionId, $record->principal, $record->sub, $record->sid,
            $record->idToken, time() + $ttlSeconds,
        );
    }

    public function delete(string $sessionId): void
    {
        unset($this->sessions[$sessionId]);
    }

    public function deleteBySubject(string $sub, ?string $sid = null): int
    {
        $removed = 0;
        foreach ($this->sessions as $sessionId => $record) {
            if ($record->sub !== $sub || ($sid !== null && $record->sid !== $sid)) {
                continue;
            }
            unset($this->sessions[$sessionId]);
            $removed++;
        }

        return $removed;
    }

    public function count(): int
    {
        return count($this->sessions);
    }
}
