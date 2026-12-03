<?php

declare(strict_types=1);

namespace Zana\Security\Passkey;

use Zana\Database\ConnectionInterface;
use Zana\Security\Passkey\Internal\Base64Url;

/**
 * Passkeys in a table of the application's database (FE-87, with mj-zana/database): create it with
 * `security:install-passkeys`, which writes a migration returning PasskeysMigration.
 *
 * A credential id can be 1023 bytes, too long for a key on every database, so a row is keyed by the SHA-256 of the
 * id, and holds the id itself beside it.
 */
final readonly class DatabasePasskeyStore implements PasskeyStoreInterface
{
    public const string TABLE = 'passkeys';

    public function __construct(
        private ConnectionInterface $connection,
        private string $table = self::TABLE,
    ) {
    }

    public function find(string $credentialId): ?PasskeyCredential
    {
        $row = $this->connection->table($this->table)->where('id_hash', self::hash($credentialId))->first();

        return $row === null ? null : self::credential($row);
    }

    public function forUser(string $userId): array
    {
        return array_map(self::credential(...), $this->connection->table($this->table)
            ->where('user_id', $userId)->orderBy('created_at')->orderBy('id_hash')->get());
    }

    public function add(PasskeyCredential $credential): bool
    {
        // On a conflict nothing changes and no row counts: the first registration of an id keeps it.
        return $this->connection->table($this->table)->upsert([
            'id_hash' => self::hash($credential->id),
            'credential_id' => Base64Url::encode($credential->id),
            'user_id' => $credential->userId,
            'user_handle' => Base64Url::encode($credential->userHandle),
            'public_key' => Base64Url::encode($credential->publicKey),
            'sign_count' => $credential->signCount,
            'backup_eligible' => $credential->backupEligible ? 1 : 0,
            'backed_up' => $credential->backedUp ? 1 : 0,
            'transports' => implode(',', $credential->transports),
            'aaguid' => bin2hex($credential->aaguid),
            'name' => $credential->name,
            'created_at' => $credential->createdAt,
            'last_used_at' => $credential->lastUsedAt,
        ], uniqueBy: 'id_hash', update: []) > 0;
    }

    public function recordUse(string $credentialId, int $expectedCount, int $signCount, bool $backedUp, int $at): bool
    {
        $query = fn () => $this->connection->table($this->table)->where('id_hash', self::hash($credentialId))->where('sign_count', $expectedCount);
        if ($query()->update(['sign_count' => $signCount, 'backed_up' => $backedUp ? 1 : 0, 'last_used_at' => $at]) > 0) {
            return true;
        }

        // MySQL counts changed rows: a passkey that keeps its counter at 0, used twice in one second, changes none.
        return $expectedCount === $signCount && $query()->exists();
    }

    public function rename(string $userId, string $credentialId, string $name): bool
    {
        $query = fn () => $this->connection->table($this->table)->where('id_hash', self::hash($credentialId))->where('user_id', $userId);

        return $query()->update(['name' => $name]) > 0 || $query()->exists();
    }

    public function remove(string $userId, string $credentialId): bool
    {
        return $this->connection->table($this->table)
            ->where('id_hash', self::hash($credentialId))->where('user_id', $userId)
            ->delete() > 0;
    }

    private static function hash(string $credentialId): string
    {
        return hash('sha256', $credentialId);
    }

    /**
     * @param array<string, mixed> $row
     */
    private static function credential(array $row): PasskeyCredential
    {
        $transports = (string) ($row['transports'] ?? '');

        return new PasskeyCredential(
            (string) Base64Url::decode((string) $row['credential_id']),
            (string) $row['user_id'],
            (string) Base64Url::decode((string) $row['user_handle']),
            (string) Base64Url::decode((string) $row['public_key']),
            (int) $row['sign_count'],
            (bool) (int) $row['backup_eligible'],
            (bool) (int) $row['backed_up'],
            $transports === '' ? [] : explode(',', $transports),
            (string) hex2bin((string) $row['aaguid']),
            (string) $row['name'],
            (int) $row['created_at'],
            $row['last_used_at'] === null ? null : (int) $row['last_used_at'],
        );
    }
}
