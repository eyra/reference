<?php
// Everything the two parts remember, in one SQLite file: values that are used once (a
// sign-in code, a launch token ID) or for a while (a questionnaire session, Next's key
// set), each with the Unix time it expires at, and the webhook deliveries still to retry.
// A real host would use its own database; what matters is that used launch IDs survive a
// restart until they expire (spec §3.3).

declare(strict_types=1);

namespace Reference\Common;

use PDO;

final class Store
{
    private PDO $db;

    public function __construct(string $path)
    {
        $this->db = new PDO('sqlite:' . $path, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        // Several requests at once: wait for each other's writes instead of failing
        $this->db->exec('PRAGMA busy_timeout = 10000');
        $this->db->exec('PRAGMA journal_mode = WAL');
        $this->db->exec('CREATE TABLE IF NOT EXISTS entries (
            key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at INTEGER NOT NULL)');
        $this->db->exec('CREATE TABLE IF NOT EXISTS deliveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL,
            next_attempt_at REAL NOT NULL, delay REAL NOT NULL, deadline INTEGER NOT NULL)');
    }

    /** Stores $value under $key unless a live value is there already. */
    public function putNew(string $key, mixed $value, int $expiresAt): bool
    {
        return $this->transaction(function () use ($key, $value, $expiresAt) {
            if ($this->fetch($key) !== null) {
                return false;
            }
            $this->put($key, $value, $expiresAt);
            return true;
        });
    }

    public function put(string $key, mixed $value, int $expiresAt): void
    {
        $this->db->prepare('INSERT OR REPLACE INTO entries (key, value, expires_at) VALUES (?, ?, ?)')
            ->execute([$key, json_encode($value, JSON_THROW_ON_ERROR), $expiresAt]);
    }

    /** The live value under $key, or null. */
    public function fetch(string $key): mixed
    {
        $query = $this->db->prepare('SELECT value FROM entries WHERE key = ? AND expires_at > ?');
        $query->execute([$key, time()]);
        $value = $query->fetchColumn();
        return $value === false ? null : json_decode($value, true);
    }

    /** Removes and returns the live value under $key: only one request ever gets it. */
    public function take(string $key): mixed
    {
        return $this->transaction(function () use ($key) {
            $value = $this->fetch($key);
            $this->db->prepare('DELETE FROM entries WHERE key = ?')->execute([$key]);
            return $value;
        });
    }

    /** Runs $work in a write transaction, so no other request writes in between. */
    public function transaction(callable $work): mixed
    {
        $this->db->exec('BEGIN IMMEDIATE');
        try {
            $result = $work();
            $this->db->exec('COMMIT');
            return $result;
        } catch (\Throwable $error) {
            $this->db->exec('ROLLBACK');
            throw $error;
        }
    }

    /** A signing key kept under $name, made on first use. */
    public function signingKey(string $name): array
    {
        $key = $this->fetch("signing_key:$name");
        if ($key === null) {
            $this->putNew("signing_key:$name", Jwt::generateKey(), PHP_INT_MAX);
            $key = $this->fetch("signing_key:$name");
        }
        return $key;
    }

    public function addDelivery(array $payload, float $firstAttemptAt, float $delay, int $deadline): void
    {
        $this->db->prepare('INSERT INTO deliveries (payload, next_attempt_at, delay, deadline) VALUES (?, ?, ?, ?)')
            ->execute([json_encode($payload, JSON_THROW_ON_ERROR), $firstAttemptAt, $delay, $deadline]);
    }

    /** Deliveries whose next attempt is due. */
    public function dueDeliveries(): array
    {
        $query = $this->db->prepare('SELECT * FROM deliveries WHERE next_attempt_at <= ? ORDER BY next_attempt_at');
        $query->execute([microtime(true)]);
        return array_map(
            fn ($row) => ['payload' => json_decode($row['payload'], true)] + $row,
            $query->fetchAll(PDO::FETCH_ASSOC)
        );
    }

    public function rescheduleDelivery(int $id, float $nextAttemptAt, float $delay): void
    {
        $this->db->prepare('UPDATE deliveries SET next_attempt_at = ?, delay = ? WHERE id = ?')
            ->execute([$nextAttemptAt, $delay, $id]);
    }

    public function removeDelivery(int $id): void
    {
        $this->db->prepare('DELETE FROM deliveries WHERE id = ?')->execute([$id]);
    }

    /** Forgets values that expired. */
    public function sweep(): void
    {
        $this->db->prepare('DELETE FROM entries WHERE expires_at <= ?')->execute([time()]);
    }
}
