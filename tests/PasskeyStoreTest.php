<?php

declare(strict_types=1);

namespace Zana\Security\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Zana\Cache\ArrayCache as AtomicArrayCache;
use Zana\Database\ConnectionFactory;
use Zana\Security\Passkey\DatabasePasskeyStore;
use Zana\Security\Passkey\PasskeyCredential;
use Zana\Security\Passkey\Passkeys;
use Zana\Security\Passkey\PasskeysMigration;
use Zana\Security\Passkey\PasskeyStoreInterface;
use Zana\Security\TokenSigner;

/**
 * FE-87: DatabasePasskeyStore on SQLite, MySQL and PostgreSQL, and the in-memory store of the tests, behave alike.
 */
final class PasskeyStoreTest extends TestCase
{
    /**
     * @return array<string, array{string}>
     */
    public static function drivers(): array
    {
        return ['memory' => ['memory'], ...Databases::names()];
    }

    #[DataProvider('drivers')]
    public function testAddFindListRenameAndRemove(string $driver): void
    {
        $store = $this->store($driver);
        $long = random_bytes(1023);
        $first = self::credential($long, 'ada', createdAt: 100);
        $second = self::credential("\x00\xffkey", 'ada', createdAt: 200, transports: []);

        $this->assertTrue($store->add($second));
        $this->assertTrue($store->add($first));
        $this->assertTrue($store->add(self::credential('grace-key', 'grace')));
        $this->assertFalse($store->add(self::credential($long, 'grace', name: 'Stolen')), 'an id stored already');

        $this->assertEquals($first, $store->find($long), 'every field read back as written, a 1023-byte id too');
        $this->assertNull($store->find('missing'));
        $this->assertSame([$long, "\x00\xffkey"], array_map(static fn (PasskeyCredential $c): string => $c->id, $store->forUser('ada')), 'oldest first');
        $this->assertSame([], $store->forUser('nobody'));

        $this->assertFalse($store->rename('grace', $long, 'Mine'));
        $this->assertTrue($store->rename('ada', $long, 'Pixel'));
        $this->assertTrue($store->rename('ada', $long, 'Pixel'), 'the same name again: the passkey is there');
        $this->assertSame('Pixel', $store->find($long)?->name);

        $this->assertFalse($store->remove('grace', $long));
        $this->assertTrue($store->remove('ada', $long));
        $this->assertFalse($store->remove('ada', $long));
        $this->assertNull($store->find($long));
        $this->assertCount(1, $store->forUser('ada'));
    }

    #[DataProvider('drivers')]
    public function testRecordUseChecksTheCounterItWasReadWith(string $driver): void
    {
        $store = $this->store($driver);
        $store->add(self::credential('counted', 'ada', signCount: 5));

        $this->assertTrue($store->recordUse('counted', 5, 6, true, 1000));
        $this->assertFalse($store->recordUse('counted', 5, 7, true, 1001), 'read at 5, but it is 6 now');
        $credential = $store->find('counted');
        $this->assertSame([6, 1000, true], [$credential?->signCount, $credential?->lastUsedAt, $credential?->backedUp]);
        $this->assertFalse($store->recordUse('missing', 0, 1, false, 1000));

        // A synced passkey keeps its counter at 0: two sign-ins in one second change nothing, and both pass.
        $store->add(self::credential('synced', 'ada'));
        $this->assertTrue($store->recordUse('synced', 0, 0, true, 2000));
        $this->assertTrue($store->recordUse('synced', 0, 0, true, 2000));
    }

    #[DataProvider('drivers')]
    public function testASignInRunsOnTheStore(string $driver): void
    {
        $store = $this->store($driver);
        $users = new PasskeyUsers();
        $passkeys = new Passkeys($store, $users, new TokenSigner(str_repeat('s', 32)), new AtomicArrayCache(), 'example.com', 'Billets RDC', ['https://example.com']);
        $device = new SoftAuthenticator('rs256', step: 1);

        $passkeys->register($users->users['grace'], $device->create($passkeys->registrationOptions($users->users['grace'], 'grace')));
        $signedIn = [];
        foreach ([1, 2] as $time) {
            $signedIn[] = $passkeys->authenticate($device->get($passkeys->authenticationOptions()))->identifier();
        }
        $this->assertSame(['grace', 'grace'], $signedIn);
        $this->assertSame(2, $store->find($device->credentialId)?->signCount);
    }

    private function store(string $driver): PasskeyStoreInterface
    {
        if ($driver === 'memory') {
            return new MemoryPasskeyStore();
        }
        $settings = Databases::settings($driver);
        if (is_string($settings)) {
            $this->markTestSkipped($settings);
        }
        $db = ConnectionFactory::create($settings);
        (new PasskeysMigration())->down($db->schema());
        (new PasskeysMigration())->up($db->schema());

        return new DatabasePasskeyStore($db);
    }

    /**
     * @param list<string> $transports
     */
    private static function credential(string $id, string $userId, int $signCount = 0, int $createdAt = 100, string $name = 'Phone', array $transports = ['internal', 'hybrid']): PasskeyCredential
    {
        return new PasskeyCredential($id, $userId, random_bytes(32), random_bytes(77), $signCount, true, false, $transports, random_bytes(16), $name, $createdAt);
    }
}
