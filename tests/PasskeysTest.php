<?php

declare(strict_types=1);

namespace Zana\Security\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Zana\Cache\ArrayCache as AtomicArrayCache;
use Zana\Events\EventDispatcher;
use Zana\Events\ListenerProvider;
use Zana\Http\Exception\TooManyRequestsHttpException;
use Zana\Security\Event\PasskeyRegistered;
use Zana\Security\Event\PasskeyRemoved;
use Zana\Security\Event\SecurityEvent;
use Zana\Security\Event\SignInFailed;
use Zana\Security\Event\SignInSucceeded;
use Zana\Security\Event\TwoFactorFailed;
use Zana\Security\Passkey\Internal\Base64Url;
use Zana\Security\Passkey\Internal\Bytes;
use Zana\Security\Passkey\Internal\Cbor;
use Zana\Security\Passkey\PasskeyCredential;
use Zana\Security\Passkey\PasskeyException;
use Zana\Security\Passkey\Passkeys;
use Zana\Security\Passkey\PasskeyStoreInterface;
use Zana\Security\PasswordHasher;
use Zana\Security\PasswordUserProviderInterface;
use Zana\Security\RateLimit\RateLimiter;
use Zana\Security\SecurityContext;
use Zana\Security\SecurityException;
use Zana\Security\Session\LoginResult;
use Zana\Security\Session\SessionLogin;
use Zana\Security\TokenSigner;
use Zana\Security\UserInterface;
use Zana\Session\Session;

final class PasskeyUsers implements PasswordUserProviderInterface
{
    /** @var array<string, User> */
    public array $users;

    public function __construct(public string $hash = '')
    {
        $this->users = ['ada' => new User('ada'), 'grace' => new User('grace')];
    }

    public function findByIdentifier(string $identifier): ?UserInterface
    {
        return $this->users[$identifier] ?? null;
    }

    public function findByLogin(string $login): ?UserInterface
    {
        return $this->users[strstr($login, '@', true) ?: $login] ?? null;
    }

    public function passwordHashFor(UserInterface $user): string
    {
        return $this->hash;
    }
}

final class MemoryPasskeyStore implements PasskeyStoreInterface
{
    /** @var array<string, PasskeyCredential> */
    public array $credentials = [];

    public bool $loseRaces = false;

    public function find(string $credentialId): ?PasskeyCredential
    {
        return $this->credentials[$credentialId] ?? null;
    }

    public function forUser(string $userId): array
    {
        $mine = array_values(array_filter($this->credentials, static fn (PasskeyCredential $c): bool => $c->userId === $userId));
        usort($mine, static fn (PasskeyCredential $a, PasskeyCredential $b): int => $a->createdAt <=> $b->createdAt);

        return $mine;
    }

    public function add(PasskeyCredential $credential): bool
    {
        if (isset($this->credentials[$credential->id])) {
            return false;
        }
        $this->credentials[$credential->id] = $credential;

        return true;
    }

    public function recordUse(string $credentialId, int $expectedCount, int $signCount, bool $backedUp, int $at): bool
    {
        $c = $this->credentials[$credentialId] ?? null;
        if ($this->loseRaces || $c === null || $c->signCount !== $expectedCount) {
            return false;
        }
        $this->credentials[$credentialId] = new PasskeyCredential($c->id, $c->userId, $c->userHandle, $c->publicKey, $signCount, $c->backupEligible, $backedUp, $c->transports, $c->aaguid, $c->name, $c->createdAt, $at);

        return true;
    }

    public function rename(string $userId, string $credentialId, string $name): bool
    {
        $c = $this->credentials[$credentialId] ?? null;
        if ($c === null || $c->userId !== $userId) {
            return false;
        }
        $this->credentials[$credentialId] = new PasskeyCredential($c->id, $c->userId, $c->userHandle, $c->publicKey, $c->signCount, $c->backupEligible, $c->backedUp, $c->transports, $c->aaguid, $name, $c->createdAt, $c->lastUsedAt);

        return true;
    }

    public function remove(string $userId, string $credentialId): bool
    {
        if (($this->credentials[$credentialId] ?? null)?->userId !== $userId) {
            return false;
        }
        unset($this->credentials[$credentialId]);

        return true;
    }
}

/**
 * FE-87: passkeys. Registration and sign-in with a software authenticator for each accepted algorithm, then an
 * attacker's every move: each must be refused, with the reason the logs get.
 */
final class PasskeysTest extends TestCase
{
    private int $now = 1_800_000_000;

    /** @var list<SecurityEvent> */
    private array $events = [];

    private PasskeyUsers $users;

    private MemoryPasskeyStore $store;

    private AtomicArrayCache $cache;

    protected function setUp(): void
    {
        $this->users = new PasskeyUsers((new PasswordHasher(['cost' => 4], PASSWORD_BCRYPT))->hash('secret-pass'));
        $this->store = new MemoryPasskeyStore();
        $this->cache = new AtomicArrayCache();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function algorithms(): array
    {
        return ['ES256' => ['es256'], 'EdDSA' => ['eddsa'], 'RS256' => ['rs256']];
    }

    #[DataProvider('algorithms')]
    public function testAUserRegistersAPasskeyAndSignsInWithIt(string $algorithm): void
    {
        $passkeys = $this->passkeys();
        $ada = $this->users->users['ada'];
        $device = new SoftAuthenticator($algorithm, step: 1);

        $options = $passkeys->registrationOptions($ada, 'ada@example.com', 'Ada Lovelace');
        $this->assertSame(['id' => 'example.com', 'name' => 'Billets RDC'], $options['rp']);
        $this->assertSame(['ada@example.com', 'Ada Lovelace'], [$options['user']['name'], $options['user']['displayName']]);
        $this->assertSame([-7, -8, -257], array_column($options['pubKeyCredParams'], 'alg'));
        $this->assertSame(['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'], $options['authenticatorSelection']);
        $this->assertSame('none', $options['attestation']);
        $this->assertSame(300_000, $options['timeout']);

        $credential = $passkeys->register($ada, (string) json_encode($device->create($options)), "  iPhone\x00 of Ada ");
        $this->assertSame($device->credentialId, $credential->id);
        $this->assertSame('iPhone of Ada', $credential->name);
        $this->assertSame(['internal', 'hybrid'], $credential->transports);
        $this->assertTrue($credential->backupEligible && $credential->backedUp);
        $this->assertSame('00000000-0000-0000-0000-000000000000', $credential->aaguidText());
        $this->assertSame($device->userHandle, $credential->userHandle);
        $this->assertSame(32, strlen($credential->userHandle), 'a random handle, never the user id');

        // Usernameless: nothing typed, no credential listed; the browser offers this site's passkeys.
        $options = $passkeys->authenticationOptions();
        $this->assertSame(['rpId' => 'example.com', 'timeout' => 300_000, 'userVerification' => 'required', 'allowCredentials' => []], array_diff_key($options, ['challenge' => 0]));
        $this->assertSame('ada', $passkeys->authenticate($device->get($options))->identifier());
        $stored = $this->store->find($device->credentialId);
        $this->assertSame([1, $this->now], [$stored?->signCount, $stored?->lastUsedAt]);

        $this->assertSame('ada', $passkeys->authenticate($device->get($passkeys->authenticationOptions()))->identifier(), 'and again');
        $this->assertInstanceOf(PasskeyRegistered::class, $this->events[0]);
        $this->assertSame([$credential->idText(), 'iPhone of Ada'], [$this->events[0]->credentialId, $this->events[0]->name]);
    }

    public function testASecondPasskeyKeepsTheUserHandleAndTheFirstIsExcluded(): void
    {
        $passkeys = $this->passkeys();
        $ada = $this->users->users['ada'];
        $phone = new SoftAuthenticator();
        $passkeys->register($ada, $phone->create($passkeys->registrationOptions($ada, 'ada')));

        $options = $passkeys->registrationOptions($ada, 'ada');
        $this->assertSame([['type' => 'public-key', 'id' => Base64Url::encode($phone->credentialId), 'transports' => ['internal', 'hybrid']]], $options['excludeCredentials']);
        $this->assertSame(Base64Url::encode($phone->userHandle), $options['user']['id'], 'one handle per user: the authenticator replaces, never duplicates');
        $key = new SoftAuthenticator('eddsa');
        $passkeys->register($ada, $key->create($options), 'Key');
        $this->assertCount(2, $passkeys->credentials($ada));

        // As a second factor, only the user's passkeys are listed.
        $listed = array_column($passkeys->authenticationOptions($ada)['allowCredentials'], 'id');
        $this->assertSame([Base64Url::encode($phone->credentialId), Base64Url::encode($key->credentialId)], $listed);
        $this->assertSame([], $passkeys->authenticationOptions($this->users->users['grace'])['allowCredentials']);
    }

    public function testRenameAndRemoveOnlyTheUsersOwnPasskeys(): void
    {
        $passkeys = $this->passkeys();
        [$ada, $grace] = [$this->users->users['ada'], $this->users->users['grace']];
        $device = new SoftAuthenticator();
        $id = $passkeys->register($ada, $device->create($passkeys->registrationOptions($ada, 'ada')))->idText();

        $this->assertFalse($passkeys->rename($grace, $id, 'Mine now'));
        $this->assertFalse($passkeys->remove($grace, $id));
        $this->assertFalse($passkeys->remove($ada, '!!!'));
        $this->assertTrue($passkeys->rename($ada, $id, 'Pixel'));
        $this->assertSame('Pixel', $passkeys->credentials($ada)[0]->name);
        $this->assertTrue($passkeys->remove($ada, $id));
        $this->assertFalse($passkeys->hasPasskeys($ada));
        $this->assertInstanceOf(PasskeyRemoved::class, end($this->events));

        $this->assertRefused(PasskeyException::UNKNOWN_CREDENTIAL, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions())), 'a removed passkey');
    }

    // The acceptance criteria: a replayed challenge, another origin, another relying party, a lower counter.

    public function testAReplayedResponseIsRefused(): void
    {
        [$passkeys, $device] = $this->registered();
        $response = $device->get($passkeys->authenticationOptions());
        $passkeys->authenticate($response);

        $this->assertRefused(PasskeyException::REPLAYED, fn () => $passkeys->authenticate($response));

        $options = $passkeys->registrationOptions($this->users->users['ada'], 'ada');
        $second = new SoftAuthenticator();
        $answer = $second->create($options);
        $passkeys->register($this->users->users['ada'], $answer);
        $this->assertRefused(PasskeyException::REPLAYED, fn () => $passkeys->register($this->users->users['ada'], $answer), 'a registration replayed');
    }

    public function testAChallengeIsUsedOnceEvenWhenTheFirstAnswerFailed(): void
    {
        [$passkeys, $device] = $this->registered();
        $options = $passkeys->authenticationOptions();
        $this->assertRefused(PasskeyException::SIGNATURE, fn () => $passkeys->authenticate($device->get($options, ['signature' => str_repeat("\x30", 70)])));
        $this->assertRefused(PasskeyException::REPLAYED, fn () => $passkeys->authenticate($device->get($options)));
    }

    public function testAnotherOriginIsRefused(): void
    {
        [$passkeys, $device] = $this->registered();
        foreach (['https://evil.example', 'https://example.com.evil.example', 'http://example.com', 'https://login.example.com', 'null'] as $origin) {
            $this->assertRefused(PasskeyException::ORIGIN, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['origin' => $origin])), $origin);
        }
        $this->assertRefused(PasskeyException::ORIGIN, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['crossOrigin' => true])), 'framed by another site');
        $this->assertRefused(PasskeyException::ORIGIN, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['crossOrigin' => 'yes'])), 'crossOrigin not false');

        $ada = $this->users->users['ada'];
        $this->assertRefused(PasskeyException::ORIGIN, fn () => $passkeys->register($ada, (new SoftAuthenticator(origin: 'https://evil.example'))->create($passkeys->registrationOptions($ada, 'ada'))), 'registration');
        // A browser serialises the origin in lower case, without a slash: anything else did not come from one.
        $this->assertRefused(PasskeyException::ORIGIN, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['origin' => 'https://EXAMPLE.com'])), 'upper case');
        $this->assertRefused(PasskeyException::ORIGIN, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['origin' => 'https://example.com/'])), 'a trailing slash');

        // The configured origin may be written loosely.
        $loose = new Passkeys($this->store, $this->users, new TokenSigner(str_repeat('s', 32), fn (): int => $this->now), $this->cache, 'example.com', 'x', ['HTTPS://Example.com/'], clock: fn (): int => $this->now);
        $this->assertSame('ada', $loose->authenticate($device->get($loose->authenticationOptions()))->identifier());
    }

    public function testAnotherRelyingPartyIsRefused(): void
    {
        [$passkeys, $device] = $this->registered();
        $this->assertRefused(PasskeyException::RELYING_PARTY, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['rpId' => 'evil.example'])));

        $ada = $this->users->users['ada'];
        $this->assertRefused(PasskeyException::RELYING_PARTY, fn () => $passkeys->register($ada, (new SoftAuthenticator())->create($passkeys->registrationOptions($ada, 'ada'), ['rpId' => 'example.co'])), 'registration');
    }

    public function testACounterThatDoesNotGoUpIsRefused(): void
    {
        [$passkeys, $device] = $this->registered(new SoftAuthenticator(step: 1));
        $passkeys->authenticate($device->get($passkeys->authenticationOptions()));   // 1
        $passkeys->authenticate($device->get($passkeys->authenticationOptions()));   // 2

        $this->assertRefused(PasskeyException::COUNTER, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['counter' => 1])), 'lower: a clone');
        $this->assertRefused(PasskeyException::COUNTER, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['counter' => 2])), 'equal');
        $this->assertRefused(PasskeyException::COUNTER, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['counter' => 0])), 'back to zero');
        $this->assertSame(2, $this->store->find($device->credentialId)?->signCount, 'nothing recorded');
        $this->assertSame('ada', $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['counter' => 7]))->identifier());
    }

    public function testASyncedPasskeyMayKeepItsCounterAtZero(): void
    {
        [$passkeys, $device] = $this->registered(new SoftAuthenticator(step: 0));
        for ($i = 0; $i < 3; $i++) {
            $this->assertSame('ada', $passkeys->authenticate($device->get($passkeys->authenticationOptions()))->identifier());
        }
        $this->assertSame(0, $this->store->find($device->credentialId)?->signCount);
    }

    public function testTwoSignInsRecordedAtOnceCannotBothPass(): void
    {
        [$passkeys, $device] = $this->registered();
        $this->store->loseRaces = true;
        $this->assertRefused(PasskeyException::CONFLICT, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions())));
    }

    public function testAChallengeServesOnlyItsStepItsUserAndItsTime(): void
    {
        [$passkeys, $device] = $this->registered();
        [$ada, $grace] = [$this->users->users['ada'], $this->users->users['grace']];

        // A sign-in challenge in a registration, and the other way round.
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->register($ada, (new SoftAuthenticator())->create(['user' => ['id' => 'AAAA']] + $passkeys->authenticationOptions())));
        $registration = $passkeys->registrationOptions($ada, 'ada');
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->authenticate($device->get($registration)));
        // The step the browser says it did must be the one asked.
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['type' => 'webauthn.create'])));
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->register($ada, (new SoftAuthenticator())->create($passkeys->registrationOptions($ada, 'ada'), ['type' => 'payment.get'])));

        // Ada's registration challenge does not register a passkey to Grace.
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->register($grace, (new SoftAuthenticator())->create($passkeys->registrationOptions($ada, 'ada'))));

        // A challenge made up, or signed with another secret.
        $forged = ['challenge' => Base64Url::encode(random_bytes(32))];
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->authenticate($device->get($forged)));
        $other = (new TokenSigner(str_repeat('o', 32)))->issue('passkey:sign-in', 300, ['n' => 'x']);
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->authenticate($device->get(['challenge' => Base64Url::encode($other)])));
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->authenticate($device->get(['challenge' => Base64Url::encode((new TokenSigner(str_repeat('s', 32)))->issue('passkey:sign-in', 300))])), 'no nonce');

        // Expired: the timeout passed.
        $options = $passkeys->authenticationOptions();
        $this->now += 301;
        $this->assertRefused(PasskeyException::CHALLENGE, fn () => $passkeys->authenticate($device->get($options)));
    }

    public function testTheUserMustBeVerifiedAndPresent(): void
    {
        [$passkeys, $device] = $this->registered();
        $flags = SoftAuthenticator::BE | SoftAuthenticator::BS;
        $this->assertRefused(PasskeyException::USER_VERIFICATION, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['flags' => $flags | SoftAuthenticator::UP])), 'present, not verified');
        $this->assertRefused(PasskeyException::USER_VERIFICATION, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['flags' => $flags | SoftAuthenticator::UV])), 'verified, not present');

        $ada = $this->users->users['ada'];
        $this->assertRefused(PasskeyException::USER_VERIFICATION, fn () => $passkeys->register($ada, (new SoftAuthenticator(flags: SoftAuthenticator::UP))->create($passkeys->registrationOptions($ada, 'ada'))), 'registration');
    }

    public function testTheSignatureCoversTheAuthenticatorDataAndTheClientData(): void
    {
        [$passkeys, $device] = $this->registered();
        $this->assertRefused(PasskeyException::SIGNATURE, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['signature' => $device->sign('something else')])));
        $this->assertRefused(PasskeyException::SIGNATURE, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['clientDataAfterSigning' => ['extra' => ['other_keys_can_be_added_here' => 'x']]])), 'client data changed after signing, still valid on its own');

        // Another authenticator's signature, with the registered credential id.
        $thief = new SoftAuthenticator();
        $thief->credentialId = $device->credentialId;
        $thief->userHandle = $device->userHandle;
        $this->assertRefused(PasskeyException::SIGNATURE, fn () => $passkeys->authenticate($thief->get($passkeys->authenticationOptions())));
    }

    public function testThePasskeyMustBelongToTheUserItNames(): void
    {
        [$passkeys, $device] = $this->registered();
        $this->assertRefused(PasskeyException::UNKNOWN_CREDENTIAL, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['userHandle' => Base64Url::encode(random_bytes(32))])), 'another handle');
        $this->assertRefused(PasskeyException::UNKNOWN_CREDENTIAL, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['userHandle' => null])), 'no handle in a usernameless sign-in');
        $this->assertSame('ada', $passkeys->authenticate($device->get($passkeys->authenticationOptions($this->users->users['ada']), ['userHandle' => null]))->identifier(), 'no handle needed when the user was named');

        // Grace's second-factor options do not accept Ada's passkey.
        $this->assertRefused(PasskeyException::UNKNOWN_CREDENTIAL, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions($this->users->users['grace']))));

        $stranger = new SoftAuthenticator();
        $this->assertRefused(PasskeyException::UNKNOWN_CREDENTIAL, fn () => $passkeys->authenticate($stranger->get($passkeys->authenticationOptions())), 'not registered');

        unset($this->users->users['ada']);
        $this->assertRefused(PasskeyException::UNKNOWN_CREDENTIAL, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions())), 'the user was deleted');
    }

    public function testAPasskeyIsRegisteredOnce(): void
    {
        [$passkeys, $device] = $this->registered();
        [$ada, $grace] = [$this->users->users['ada'], $this->users->users['grace']];
        $this->assertRefused(PasskeyException::DUPLICATE, fn () => $passkeys->register($grace, $device->create($passkeys->registrationOptions($grace, 'grace'))), 'Ada\'s credential id, for Grace');
        $this->assertRefused(PasskeyException::DUPLICATE, fn () => $passkeys->register($ada, $device->create($passkeys->registrationOptions($ada, 'ada'))));
        $this->assertSame('ada', $this->store->find($device->credentialId)?->userId);
    }

    public function testABackupEligibilityThatChangesIsRefused(): void
    {
        [$passkeys, $device] = $this->registered();
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['flags' => SoftAuthenticator::UP | SoftAuthenticator::UV])));
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $passkeys->authenticate($device->get($passkeys->authenticationOptions(), ['flags' => SoftAuthenticator::UP | SoftAuthenticator::UV | SoftAuthenticator::BS])), 'backed up, not eligible');
    }

    public function testOnlyTheAcceptedKeysAreRegistered(): void
    {
        $passkeys = $this->passkeys();
        $ada = $this->users->users['ada'];
        $register = fn (SoftAuthenticator $device, array $tamper = []) => $passkeys->register($ada, $device->create($passkeys->registrationOptions($ada, 'ada'), $tamper));
        $es = new SoftAuthenticator();

        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register(new SoftAuthenticator('rs1024')), 'RSA of 1024 bits');
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($es, ['coseKey' => [3 => -36] + $es->coseKey]), 'ES512');
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($es, ['coseKey' => [-1 => 2] + $es->coseKey]), 'P-384 with ES256');
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($es, ['coseKey' => [-3 => new Bytes(str_repeat("\x01", 32))] + $es->coseKey]), 'a point off the curve');
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($es, ['coseKey' => [-2 => new Bytes('short')] + $es->coseKey]), 'a short coordinate');
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($es, ['coseKey' => [-2 => 'text, not bytes'] + $es->coseKey]));
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($es, ['coseKey' => [1 => 2, 3 => -8, -1 => 6, -2 => new Bytes(str_repeat("\x01", 32))]]), 'EdDSA on an EC2 key');
        $rsa = new SoftAuthenticator('rs256');
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($rsa, ['coseKey' => [-2 => new Bytes("\x01")] + $rsa->coseKey]), 'exponent 1');
        $this->assertRefused(PasskeyException::ALGORITHM, fn () => $register($rsa, ['coseKey' => [-2 => new Bytes("\x01\x00\x00")] + $rsa->coseKey]), 'an even exponent');
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $register($es, ['coseKey' => [1, 2, 3]]), 'a list, not a map');
        $this->assertSame([], $this->store->credentials);
    }

    /**
     * @return array<string, array{\Closure}>
     */
    public static function malformedRegistrations(): array
    {
        $field = static fn (string $name, mixed $value): \Closure => static function (array $r) use ($name, $value): array {
            $r['response'][$name] = $value;

            return $r;
        };
        $attestation = static fn (mixed $value): \Closure => $field('attestationObject', Base64Url::encode(is_string($value) ? $value : SoftAuthenticator::cbor($value)));

        return [
            'not base64url' => [$field('attestationObject', 'a+b/c==')],
            'no client data' => [$field('clientDataJSON', '')],
            'client data not JSON' => [$field('clientDataJSON', Base64Url::encode('{"type":'))],
            'client data without a challenge' => [$field('clientDataJSON', Base64Url::encode('{"type":"webauthn.create","origin":"https://example.com"}'))],
            'attestation not CBOR' => [$attestation("\xff\xff")],
            'attestation a list' => [$attestation([1, 2])],
            'no authData' => [$attestation(['fmt' => 'none', 'attStmt' => new \stdClass()])],
            'authData as text' => [$attestation(['fmt' => 'none', 'attStmt' => new \stdClass(), 'authData' => str_repeat('a', 40)])],
            'authData too short' => [$attestation(['fmt' => 'none', 'attStmt' => new \stdClass(), 'authData' => new Bytes(str_repeat("\x00", 36))])],
            'id and rawId differ' => [static fn (array $r): array => ['id' => Base64Url::encode('other')] + $r],
            'not a public key' => [static fn (array $r): array => ['type' => 'password'] + $r],
        ];
    }

    /**
     * @param \Closure(array<string, mixed>): array<string, mixed> $spoil
     */
    #[DataProvider('malformedRegistrations')]
    public function testAMalformedRegistrationIsRefused(\Closure $spoil): void
    {
        $passkeys = $this->passkeys();
        $ada = $this->users->users['ada'];
        $response = $spoil((new SoftAuthenticator())->create($passkeys->registrationOptions($ada, 'ada')));
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $passkeys->register($ada, $response));
    }

    public function testTheAuthenticatorDataIsReadToItsLastByte(): void
    {
        $passkeys = $this->passkeys();
        $ada = $this->users->users['ada'];
        $device = new SoftAuthenticator();
        $register = fn (array $tamper) => $passkeys->register($ada, $device->create($passkeys->registrationOptions($ada, 'ada'), $tamper));

        $this->assertRefused(PasskeyException::MALFORMED, fn () => $register(['authDataTail' => "\x00"]), 'a byte after the key');
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $register(['credentialId' => str_repeat('i', 1024)]), 'a credential id of 1024 bytes');
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $register(['credentialId' => random_bytes(16)]), 'another credential id than the response\'s');
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $register(['flags' => SoftAuthenticator::UP | SoftAuthenticator::UV | SoftAuthenticator::ED]), 'extensions announced, none there');
        $this->assertSame([], $this->store->credentials);

        // Extensions that are there are read past; an attestation statement of another format is not trusted, nor refused.
        $register(['flags' => SoftAuthenticator::UP | SoftAuthenticator::UV | SoftAuthenticator::ED, 'authDataTail' => SoftAuthenticator::cbor(['credProtect' => 2]), 'fmt' => 'packed']);
        $this->assertCount(1, $this->store->credentials);
    }

    public function testAResponseTooLargeIsRefusedBeforeItIsRead(): void
    {
        [$passkeys] = $this->registered();
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $passkeys->authenticate(str_repeat(' ', 65_537)));
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $passkeys->authenticate(str_repeat('[', 100) . str_repeat(']', 100)), 'nested too deep');
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $passkeys->authenticate('{"type":"public-key","id":"' . str_repeat('A', 1400) . '","rawId":"' . str_repeat('A', 1400) . '","response":{}}'), 'an id over 1023 bytes');
        $this->assertRefused(PasskeyException::MALFORMED, fn () => $passkeys->authenticate([]));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function hostileCbor(): array
    {
        return [
            'indefinite length' => ["\x5f\x41a\xff", 'indefinite'],
            'a tag' => ["\xc0\x60", 'tag'],
            'a float' => ["\xfb\x3f\xf0\x00\x00\x00\x00\x00\x00", 'float'],
            'a reserved length' => ["\x1c", 'reserved'],
            'a string past the end' => ["\x5a\xff\xff\xff\xff", 'longer than the data'],
            'an 8-byte length' => ["\x5b\x7f\xff\xff\xff\xff\xff\xff\xff", 'longer than the data'],
            'an integer above PHP_INT_MAX' => ["\x1b\xff\xff\xff\xff\xff\xff\xff\xff", 'too large'],
            'an array past the end' => ["\x9a\x7f\xff\xff\xff", 'longer than the data'],
            'a map past the end' => ["\xba\x7f\xff\xff\xff\x01", 'longer than the data'],
            'nested nine deep' => [str_repeat("\x81", 10) . "\x00", 'deep'],
            'a repeated key' => ["\xa2\x01\x02\x01\x03", 'repeated'],
            'a text key and the same number' => ["\xa2\x01\x02\x61" . '1' . "\x03", 'repeated'],
            'a byte string as a key' => ["\xa1\x41a\x01", 'key'],
            'text that is not UTF-8' => ["\x62\xc3\x28", 'UTF-8'],
            'bytes after the end' => ["\x01\x02", 'after the end'],
            'nothing' => ['', 'ends early'],
            'a cut length' => ["\x19\x01", 'ends early'],
        ];
    }

    #[DataProvider('hostileCbor')]
    public function testTheCborReaderRefusesWhatWebAuthnDoesNotUse(string $bytes, string $why): void
    {
        try {
            Cbor::decode($bytes);
            $this->fail('accepted');
        } catch (PasskeyException $e) {
            $this->assertSame(PasskeyException::MALFORMED, $e->reason);
            $this->assertStringContainsString($why, $e->getMessage());
        }
    }

    public function testTheCborReaderReadsWhatWebAuthnUses(): void
    {
        $this->assertSame([1 => 2, 3 => -7, -1 => 1, 'fmt' => 'none', 'ok' => [true, false, null, -1000000, 4294967296]], Cbor::decode(SoftAuthenticator::cbor([1 => 2, 3 => -7, -1 => 1, 'fmt' => 'none', 'ok' => [true, false, null, -1000000, 4294967296]])));
        $this->assertEquals(new Bytes('abc'), Cbor::decode("\x43abc"));
        $this->assertSame(PHP_INT_MAX, Cbor::decode("\x1b\x7f\xff\xff\xff\xff\xff\xff\xff"));
        $this->assertSame(PHP_INT_MIN, Cbor::decode("\x3b\x7f\xff\xff\xff\xff\xff\xff\xff"));
    }

    public function testTheOptionsAreChecked(): void
    {
        foreach ([['', ['https://example.com'], 300], ['example.com', [], 300], ['example.com', ['https://example.com'], 10], ['example.com', ['https://example.com'], 7200]] as $arguments) {
            try {
                new Passkeys($this->store, $this->users, new TokenSigner(str_repeat('s', 32)), $this->cache, $arguments[0], 'x', $arguments[1], timeout: $arguments[2]);
                $this->fail('accepted ' . json_encode($arguments));
            } catch (SecurityException $e) {
                $this->assertNotInstanceOf(PasskeyException::class, $e);
            }
        }
    }

    public function testWithoutAnAtomicCacheAChallengeIsStillUsedOnce(): void
    {
        $this->cache = new AtomicArrayCache();
        $passkeys = $this->passkeys(new ArrayCache());
        $device = new SoftAuthenticator();
        $ada = $this->users->users['ada'];
        $passkeys->register($ada, $device->create($passkeys->registrationOptions($ada, 'ada')));
        $response = $device->get($passkeys->authenticationOptions());
        $passkeys->authenticate($response);
        $this->assertRefused(PasskeyException::REPLAYED, fn () => $passkeys->authenticate($response));
    }

    public function testTheScriptCarriesTheNonceAndCannotEndItsElementEarly(): void
    {
        $html = Passkeys::script('n"><img src=x>');
        $this->assertStringStartsWith('<script nonce="n&quot;&gt;&lt;img src=x&gt;">', $html);
        $this->assertSame(1, substr_count(strtolower($html), '</script'));
        $this->assertStringEndsWith('</script>', $html);
        $this->assertStringNotContainsString('eval(', $html);
        $this->assertStringNotContainsString('innerHTML', $html);
        $this->assertDoesNotMatchRegularExpression('/\son[a-z]+=/', $html, 'no inline handler');
    }

    // SessionLogin: a passkey alone, and a passkey after the password.

    public function testSessionLoginSignsInWithAPasskey(): void
    {
        [$passkeys, $device] = $this->registered();
        [$login, $session, $context] = $this->login($passkeys);

        $result = $login->signInWithPasskey((string) json_encode($device->get($passkeys->authenticationOptions())), '10.0.0.1');
        $this->assertTrue($result->signedIn());
        $this->assertSame('ada', $session->get(SessionLogin::SESSION_KEY));
        $this->assertSame('ada', $context->user()?->identifier());
        $succeeded = array_values(array_filter($this->events, static fn (SecurityEvent $e): bool => $e instanceof SignInSucceeded));
        $this->assertSame('session+passkey', $succeeded[0]->method);
    }

    public function testRefusedPasskeysCountAgainstTheAddress(): void
    {
        [$passkeys, $device] = $this->registered();
        [$login, $session] = $this->login($passkeys);

        for ($i = 0; $i < 5; $i++) {
            $result = $login->signInWithPasskey($device->get($passkeys->authenticationOptions(), ['origin' => 'https://evil.example']), '10.0.0.1');
            $this->assertSame([LoginResult::FAILED, PasskeyException::ORIGIN], [$result->status, $result->failure]);
        }
        $failed = array_values(array_filter($this->events, static fn (SecurityEvent $e): bool => $e instanceof SignInFailed));
        $this->assertSame(['', SignInFailed::INVALID_PASSKEY, '10.0.0.1'], [$failed[0]->login, $failed[0]->reason, $failed[0]->clientIp]);

        try {
            $login->signInWithPasskey($device->get($passkeys->authenticationOptions()), '10.0.0.1');
            $this->fail('not throttled');
        } catch (TooManyRequestsHttpException) {
        }
        $this->assertNull($session->get(SessionLogin::SESSION_KEY));
        $this->assertTrue($login->signInWithPasskey($device->get($passkeys->authenticationOptions()), '10.0.0.2')->signedIn(), 'another address');
    }

    public function testAPasskeyAsTheSecondFactorAfterThePassword(): void
    {
        [$passkeys, $device] = $this->registered();
        $grace = new SoftAuthenticator();
        $passkeys->register($this->users->users['grace'], $grace->create($passkeys->registrationOptions($this->users->users['grace'], 'grace')));
        [$login, $session] = $this->login($passkeys, secondFactor: true);

        $this->assertNull($login->secondFactorPasskeyOptions(), 'nothing pending yet');
        $result = $login->start('ada@example.com', 'secret-pass', '10.0.0.1');
        $this->assertSame([LoginResult::SECOND_FACTOR_REQUIRED, [LoginResult::PASSKEY]], [$result->status, $result->secondFactors]);
        $this->assertNull($session->get(SessionLogin::SESSION_KEY), 'not signed in by the password alone');

        $options = $login->secondFactorPasskeyOptions();
        $this->assertNotNull($options);
        $this->assertSame([Base64Url::encode($device->credentialId)], array_column($options['allowCredentials'], 'id'));

        // Grace's passkey, on Ada's pending sign-in: refused, whichever options it answers.
        $this->assertFalse($login->completeSecondFactorWithPasskey($grace->get($options), '10.0.0.1')->signedIn());
        $this->assertFalse($login->completeSecondFactorWithPasskey($grace->get($passkeys->authenticationOptions()), '10.0.0.1')->signedIn());
        $failed = array_values(array_filter($this->events, static fn (SecurityEvent $e): bool => $e instanceof TwoFactorFailed));
        $this->assertSame(['ada', TwoFactorFailed::INVALID_PASSKEY], [$failed[0]->userId, $failed[0]->reason]);

        $this->assertTrue($login->completeSecondFactorWithPasskey($device->get($login->secondFactorPasskeyOptions() ?? []), '10.0.0.1')->signedIn());
        $this->assertSame('ada', $session->get(SessionLogin::SESSION_KEY));
        $this->assertFalse($login->completeSecondFactor('123456')->signedIn(), 'nothing pending any more');
    }

    public function testWithoutTheSecondFactorSettingThePasswordAloneSignsIn(): void
    {
        [$passkeys] = $this->registered();
        [$login] = $this->login($passkeys);
        $this->assertTrue($login->start('ada@example.com', 'secret-pass')->signedIn());

        // And a user without a passkey is never asked for one.
        [$login] = $this->login($passkeys, secondFactor: true);
        $this->assertTrue($login->start('grace@example.com', 'secret-pass')->signedIn());
        $this->assertFalse($login->completeSecondFactorWithPasskey('{}')->signedIn());
    }

    public function testSignInWithPasskeyWithoutPasskeysExplainsWhatIsMissing(): void
    {
        [$login] = $this->login(null);
        $this->expectException(SecurityException::class);
        $this->expectExceptionMessage('security.passkeys.store');
        $login->signInWithPasskey('{}');
    }

    /**
     * @return array{Passkeys, SoftAuthenticator}
     */
    private function registered(?SoftAuthenticator $device = null): array
    {
        $passkeys = $this->passkeys();
        $device ??= new SoftAuthenticator();
        $ada = $this->users->users['ada'];
        $passkeys->register($ada, $device->create($passkeys->registrationOptions($ada, 'ada@example.com')));

        return [$passkeys, $device];
    }

    private function passkeys(?\Psr\SimpleCache\CacheInterface $cache = null): Passkeys
    {
        return new Passkeys(
            $this->store,
            $this->users,
            new TokenSigner(str_repeat('s', 32), fn (): int => $this->now),
            $cache ?? $this->cache,
            'example.com',
            'Billets RDC',
            ['https://example.com'],
            new EventDispatcher((new ListenerProvider())->listen(SecurityEvent::class, function (SecurityEvent $e): void {
                $this->events[] = $e;
            })),
            clock: fn (): int => $this->now,
        );
    }

    /**
     * @return array{SessionLogin, Session, SecurityContext}
     */
    private function login(?Passkeys $passkeys, bool $secondFactor = false): array
    {
        $session = new Session();
        $context = new SecurityContext();
        $events = new EventDispatcher((new ListenerProvider())->listen(SecurityEvent::class, function (SecurityEvent $e): void {
            $this->events[] = $e;
        }));

        return [new SessionLogin(
            $this->users,
            new PasswordHasher(['cost' => 4], PASSWORD_BCRYPT),
            $session,
            $context,
            new RateLimiter($this->cache, fn (): int => $this->now),
            events: $events,
            clock: fn (): int => $this->now,
            passkeys: $passkeys,
            passkeySecondFactor: $secondFactor,
        ), $session, $context];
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
