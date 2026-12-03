<?php

declare(strict_types=1);

namespace Zana\Security\Passkey;

/**
 * Where an application keeps its users' passkeys (FE-87): DatabasePasskeyStore (security.passkeys.store "database"),
 * or the application's own implementation, registered in the container.
 */
interface PasskeyStoreInterface
{
    /**
     * @param string $credentialId Raw bytes
     */
    public function find(string $credentialId): ?PasskeyCredential;

    /**
     * @return list<PasskeyCredential> The user's passkeys, oldest first
     */
    public function forUser(string $userId): array;

    /**
     * Store a new passkey; false, storing nothing, when its id is stored already.
     */
    public function add(PasskeyCredential $credential): bool;

    /**
     * Record a sign-in, only if the stored counter is still $expectedCount: whether it was. Two sign-ins at the same
     * moment with the same passkey then cannot both pass the counter check.
     */
    public function recordUse(string $credentialId, int $expectedCount, int $signCount, bool $backedUp, int $at): bool;

    public function rename(string $userId, string $credentialId, string $name): bool;

    /**
     * Remove one of the user's passkeys: whether there was one.
     */
    public function remove(string $userId, string $credentialId): bool;
}
