<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter\Session;

interface SessionStoreInterface
{
    public function create(NewSession $session, int $ttlSeconds): SessionRecord;

    public function get(string $sessionId): ?SessionRecord;

    public function touch(string $sessionId, int $ttlSeconds): void;

    public function delete(string $sessionId): void;

    public function deleteBySubject(string $sub, ?string $sid = null): int;
}
