<?php

declare(strict_types=1);

namespace Zana\Security\Tests;

use PHPUnit\Framework\TestCase;
use Zana\Cache\ArrayCache as AtomicArrayCache;
use Zana\Security\Passkey\Internal\Base64Url;
use Zana\Security\Passkey\PasskeyException;
use Zana\Security\Passkey\Passkeys;
use Zana\Security\TokenSigner;

/**
 * FE-87: what a real browser sent. Microsoft Edge, with a virtual authenticator, registered a passkey through
 * resources/passkeys.js under a strict Content-Security-Policy, and signed in with it twice (Fixtures/passkeys-edge.json,
 * with the secret and the time of that run). The verifier must accept them as they are, and refuse them altered.
 */
final class PasskeysBrowserTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $fixture;

    private int $now = 0;

    private MemoryPasskeyStore $store;

    protected function setUp(): void
    {
        $this->fixture = json_decode((string) file_get_contents(__DIR__ . '/Fixtures/passkeys-edge.json'), true, flags: JSON_THROW_ON_ERROR);
        $this->store = new MemoryPasskeyStore();
    }

    public function testEdgesRegistrationAndSignInsAreAccepted(): void
    {
        $passkeys = $this->passkeys();
        $credential = $this->register($passkeys);
        $this->assertSame('ada', $credential->userId);
        $this->assertSame(32, strlen($credential->id));
        $this->assertSame(['internal'], $credential->transports);

        foreach ($this->fixture['signIns'] as $i => $signIn) {
            $this->now = $signIn['at'];
            $this->assertSame('ada', $passkeys->authenticate($signIn['response'])->identifier(), "sign-in {$i}");
        }
        $this->assertSame(3, $this->store->find($credential->id)?->signCount, "the virtual authenticator's counter");
    }

    public function testEdgesResponsesAlteredAreRefused(): void
    {
        $passkeys = $this->passkeys();
        $this->register($passkeys);
        [$first, $second] = $this->fixture['signIns'];
        $this->now = $first['at'];

        // A byte of the signature changed.
        $response = json_decode($first['response'], true);
        $signature = (string) Base64Url::decode($response['response']['signature']);
        $signature[20] = chr(ord($signature[20]) ^ 1);
        $response['response']['signature'] = Base64Url::encode($signature);
        $this->assertRefused(PasskeyException::SIGNATURE, fn () => $passkeys->authenticate($response));

        // The authenticator data says another counter than the one signed.
        $response = json_decode($second['response'], true);
        $data = (string) Base64Url::decode($response['response']['authenticatorData']);
        $data[36] = chr((ord($data[36]) + 100) % 256);
        $response['response']['authenticatorData'] = Base64Url::encode($data);
        $this->assertRefused(PasskeyException::SIGNATURE, fn () => $passkeys->authenticate($response));

        // Both challenges were used by the attempts above: the genuine responses are now replays.
        $this->assertRefused(PasskeyException::REPLAYED, fn () => $passkeys->authenticate($first['response']));
        $this->assertRefused(PasskeyException::REPLAYED, fn () => $passkeys->authenticate($second['response']));
    }

    public function testEdgesResponsesAreRefusedByAnotherSite(): void
    {
        $origin = $this->passkeys(origins: ['https://example.com']);
        $this->now = $this->fixture['registration']['at'];
        $this->assertRefused(PasskeyException::ORIGIN, fn () => $origin->register(new User('ada'), $this->fixture['registration']['response']));

        $this->store = new MemoryPasskeyStore();
        $relyingParty = $this->passkeys(rpId: 'example.com');
        $this->assertRefused(PasskeyException::RELYING_PARTY, fn () => $relyingParty->register(new User('ada'), $this->fixture['registration']['response']));

        $secret = new Passkeys($this->store, new PasskeyUsers(), new TokenSigner(str_repeat('x', 40), fn (): int => $this->now), new AtomicArrayCache(), $this->fixture['rpId'], 'Zana', [$this->fixture['origin']], clock: fn (): int => $this->now);
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $secret->register(new User('ada'), $this->fixture['registration']['response']), 'another secret');

        $this->now = $this->fixture['registration']['at'] + 301;
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $this->passkeys()->register(new User('ada'), $this->fixture['registration']['response']), 'expired');
    }

    private function register(Passkeys $passkeys): \Zana\Security\Passkey\PasskeyCredential
    {
        $this->now = $this->fixture['registration']['at'];

        return $passkeys->register(new User($this->fixture['user']), $this->fixture['registration']['response'], 'Edge');
    }

    /**
     * @param list<string>|null $origins
     */
    private function passkeys(?string $rpId = null, ?array $origins = null): Passkeys
    {
        return new Passkeys(
            $this->store,
            new PasskeyUsers(),
            new TokenSigner($this->fixture['secret'], fn (): int => $this->now),
            new AtomicArrayCache(),
            $rpId ?? $this->fixture['rpId'],
            'Zana e2e',
            $origins ?? [$this->fixture['origin']],
            clock: fn (): int => $this->now,
        );
    }

    private function assertRefused(string $reason, \Closure $attempt, string $what = ''): void
    {
        try {
            $attempt();
            $this->fail("Accepted: {$what}");
        } catch (PasskeyException $e) {
            $this->assertSame($reason, $e->reason, "{$what}: {$e->getMessage()}");
        }
    }
}
