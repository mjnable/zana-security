<?php

declare(strict_types=1);

namespace Zana\Security\Passkey;

use Closure;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\SimpleCache\CacheInterface;
use Zana\Cache\AtomicCacheInterface;
use Zana\Security\Event\PasskeyRegistered;
use Zana\Security\Event\PasskeyRemoved;
use Zana\Security\InvalidTokenException;
use Zana\Security\Passkey\Internal\Base64Url;
use Zana\Security\Passkey\Internal\Ceremony;
use Zana\Security\Passkey\Internal\CoseKey;
use Zana\Security\Passkey\Internal\Response;
use Zana\Security\SecurityException;
use Zana\Security\TokenSigner;
use Zana\Security\UserInterface;
use Zana\Security\UserProviderInterface;

/**
 * Passkeys (FE-87): signing in with the fingerprint, face or screen lock of a phone or computer (WebAuthn).
 *
 *     $options = $passkeys->registrationOptions($user, $user->email);   // JSON for passkeys.js
 *     $passkeys->register($user, $input->string('passkey'), 'iPhone');   // what passkeys.js posted
 *
 *     $options = $passkeys->authenticationOptions();                     // any passkey of this site
 *     $user = $passkeys->authenticate($input->string('passkey'));        // or SessionLogin::signInWithPasskey()
 *
 * - A challenge is a token signed with security.secret: the browser carries it, so nothing is stored for it. It is
 *   valid for one step (registration or sign-in), for security.passkeys.timeout seconds (300), and once: its use is
 *   recorded in the cache, atomically with a mj-zana/cache store.
 * - The page that asked must be one of security.passkeys.origins, not framed by another site; the passkey must be
 *   for security.passkeys.rp_id.
 * - The authenticator must verify the user (fingerprint, face, PIN), so a passkey is two factors in one: something
 *   held and something known or been.
 * - A passkey is discoverable (stored on the authenticator with the user's handle): the browser offers it without a
 *   login typed, and in the login field's autofill.
 * - Attestation is not asked for, nor trusted: any authenticator the browser accepts is accepted.
 * - A signature counter that does not go up refuses the sign-in (a cloned authenticator); synced passkeys keep it
 *   at 0, which is allowed.
 * - Keys: ES256 (P-256), EdDSA (Ed25519), RS256 (2048 bits or more). The parser reads only what WebAuthn uses, and
 *   refuses the rest.
 *
 * Every refusal is a PasskeyException with a $reason for the logs; show the user a general message.
 */
final readonly class Passkeys
{
    public const string FIELD = 'passkey';

    private const string REGISTER = 'passkey:register';

    private const string SIGN_IN = 'passkey:sign-in';

    private Ceremony $ceremony;

    /** @var Closure(): int */
    private Closure $clock;

    /**
     * @param string $rpId The relying party: the site's domain, e.g. example.com (security.passkeys.rp_id)
     * @param list<string> $origins The pages that may ask, e.g. https://example.com (security.passkeys.origins)
     * @param int $timeout Seconds a challenge stays valid (security.passkeys.timeout)
     * @param (Closure(): int)|null $clock
     */
    public function __construct(
        private PasskeyStoreInterface $store,
        private UserProviderInterface $users,
        private TokenSigner $signer,
        private CacheInterface $cache,
        private string $rpId,
        private string $rpName,
        array $origins,
        private ?EventDispatcherInterface $events = null,
        private int $timeout = 300,
        ?Closure $clock = null,
    ) {
        if ($rpId === '' || $origins === []) {
            throw new SecurityException('Passkeys need a relying party (security.passkeys.rp_id) and at least one origin (security.passkeys.origins).');
        }
        if ($timeout < 30 || $timeout > 3600) {
            throw new SecurityException("security.passkeys.timeout must be between 30 and 3600 seconds; got {$timeout}.");
        }
        $this->ceremony = new Ceremony($rpId, $origins);
        $this->clock = $clock ?? time(...);
    }

    /**
     * The options of navigator.credentials.create(), as JSON for passkeys.js (PublicKeyCredentialCreationOptionsJSON).
     *
     * @param string $userName What the passkey is shown as on the device, usually the e-mail address
     * @param string|null $displayName The user's name; $userName by default
     *
     * @return array<string, mixed>
     */
    public function registrationOptions(UserInterface $user, string $userName, ?string $displayName = null): array
    {
        $existing = $this->store->forUser($user->identifier());
        $handle = $existing === [] ? random_bytes(32) : $existing[0]->userHandle;

        return [
            'challenge' => $this->challenge(self::REGISTER, ['u' => self::userHash($user->identifier()), 'h' => Base64Url::encode($handle)]),
            'rp' => ['id' => $this->rpId, 'name' => $this->rpName],
            'user' => ['id' => Base64Url::encode($handle), 'name' => $userName, 'displayName' => $displayName ?? $userName],
            'pubKeyCredParams' => array_map(static fn (int $alg): array => ['type' => 'public-key', 'alg' => $alg], CoseKey::algorithms()),
            'timeout' => $this->timeout * 1000,
            'attestation' => 'none',
            'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'],
            'excludeCredentials' => self::descriptors($existing),
        ];
    }

    /**
     * Check what the browser answered to registrationOptions(), and store the passkey.
     *
     * @param array<mixed>|string $response PublicKeyCredential.toJSON(): the "passkey" field passkeys.js posts
     * @param string $name What the user calls it, e.g. "iPhone": at most 100 characters
     *
     * @throws PasskeyException When it is refused
     */
    public function register(UserInterface $user, array|string $response, string $name = 'Passkey'): PasskeyCredential
    {
        $response = Response::parse($response);
        $claims = $this->consume($response->challenge, self::REGISTER);
        if (!hash_equals(self::userHash($user->identifier()), (string) ($claims['u'] ?? ''))) {
            throw new PasskeyException(PasskeyException::CHALLENGE, 'The challenge was issued to another user.');
        }
        $handle = Base64Url::decode($claims['h'] ?? null);
        if ($handle === null || $handle === '') {
            throw new PasskeyException(PasskeyException::CHALLENGE, 'The challenge carries no user handle.');
        }

        $registration = $this->ceremony->registration($response);
        $data = $registration->data;
        $credential = new PasskeyCredential(
            (string) $data->credentialId,
            $user->identifier(),
            $handle,
            $registration->publicKey,
            $data->signCount,
            $data->backupEligible,
            $data->backedUp,
            $response->transports,
            (string) $data->aaguid,
            self::name($name),
            ($this->clock)(),
        );
        if ($this->store->find($credential->id) !== null || !$this->store->add($credential)) {
            throw new PasskeyException(PasskeyException::DUPLICATE, 'This passkey is registered already.');
        }
        $this->events?->dispatch(new PasskeyRegistered($user->identifier(), $credential->idText(), $credential->name));

        return $credential;
    }

    /**
     * The options of navigator.credentials.get(), as JSON for passkeys.js (PublicKeyCredentialRequestOptionsJSON).
     *
     * @param UserInterface|null $user Only this user's passkeys, as a second factor after a password; by default
     *        any passkey of this site, chosen in the browser, so that nobody learns which logins have one
     *
     * @return array<string, mixed>
     */
    public function authenticationOptions(?UserInterface $user = null): array
    {
        return [
            'challenge' => $this->challenge(self::SIGN_IN, $user === null ? [] : ['u' => self::userHash($user->identifier())]),
            'rpId' => $this->rpId,
            'timeout' => $this->timeout * 1000,
            'userVerification' => 'required',
            'allowCredentials' => $user === null ? [] : self::descriptors($this->store->forUser($user->identifier())),
        ];
    }

    /**
     * Check what the browser answered to authenticationOptions(): the user it signs in.
     *
     * @param array<mixed>|string $response PublicKeyCredential.toJSON(): the "passkey" field passkeys.js posts
     *
     * @throws PasskeyException When it is refused
     */
    public function authenticate(array|string $response): UserInterface
    {
        $response = Response::parse($response);
        $claims = $this->consume($response->challenge, self::SIGN_IN);
        $credential = $this->store->find($response->id) ?? throw new PasskeyException(PasskeyException::UNKNOWN_CREDENTIAL, 'This passkey is not registered.');
        if (isset($claims['u']) && !hash_equals((string) $claims['u'], self::userHash($credential->userId))) {
            throw new PasskeyException(PasskeyException::UNKNOWN_CREDENTIAL, 'This passkey belongs to another user.');
        }
        // A discoverable sign-in names the user by the handle: it must be the one the passkey was registered with.
        if ($response->userHandle === null ? !isset($claims['u']) : !hash_equals($credential->userHandle, $response->userHandle)) {
            throw new PasskeyException(PasskeyException::UNKNOWN_CREDENTIAL, 'The user handle does not match the passkey.');
        }

        $data = $this->ceremony->assertion($response, CoseKey::fromCbor($credential->publicKey));
        if ($data->backupEligible !== $credential->backupEligible) {
            throw new PasskeyException(PasskeyException::MALFORMED, 'The passkey changed whether it can be backed up.');
        }
        if (($data->signCount !== 0 || $credential->signCount !== 0) && $data->signCount <= $credential->signCount) {
            throw new PasskeyException(PasskeyException::COUNTER, 'The signature counter did not go up: the authenticator may have been cloned.');
        }
        if (!$this->store->recordUse($credential->id, $credential->signCount, $data->signCount, $data->backedUp, ($this->clock)())) {
            throw new PasskeyException(PasskeyException::CONFLICT, 'Another sign-in with this passkey was recorded at the same moment.');
        }

        return $this->users->findByIdentifier($credential->userId)
            ?? throw new PasskeyException(PasskeyException::UNKNOWN_CREDENTIAL, 'The passkey\'s user no longer exists.');
    }

    /**
     * @return list<PasskeyCredential>
     */
    public function credentials(UserInterface $user): array
    {
        return $this->store->forUser($user->identifier());
    }

    public function hasPasskeys(UserInterface $user): bool
    {
        return $this->store->forUser($user->identifier()) !== [];
    }

    /**
     * @param string $credentialId PasskeyCredential::idText()
     */
    public function rename(UserInterface $user, string $credentialId, string $name): bool
    {
        $id = Base64Url::decode($credentialId);

        return $id !== null && $id !== '' && $this->store->rename($user->identifier(), $id, self::name($name));
    }

    /**
     * Remove one of the user's passkeys: whether there was one.
     *
     * @param string $credentialId PasskeyCredential::idText()
     */
    public function remove(UserInterface $user, string $credentialId): bool
    {
        $id = Base64Url::decode($credentialId);
        if ($id === null || $id === '' || !$this->store->remove($user->identifier(), $id)) {
            return false;
        }
        $this->events?->dispatch(new PasskeyRemoved($user->identifier(), Base64Url::encode($id)));

        return true;
    }

    /**
     * passkeys.js in a script element with the page's Content-Security-Policy nonce (the request attribute
     * "csp_nonce" of SecurityHeadersMiddleware). It binds to elements with data-passkey: no inline handler.
     */
    public static function script(string $nonce): string
    {
        static $code = null;
        $code ??= (string) file_get_contents(dirname(__DIR__, 2) . '/resources/passkeys.js');

        return '<script nonce="' . htmlspecialchars($nonce, ENT_QUOTES) . '">' . $code . '</script>';
    }

    /**
     * @param array<string, string> $claims
     */
    private function challenge(string $step, array $claims): string
    {
        return Base64Url::encode($this->signer->issue($step, $this->timeout, [...$claims, 'n' => Base64Url::encode(random_bytes(16))]));
    }

    /**
     * Check a challenge the browser signed, and record its use.
     *
     * @return array<string, mixed> Its claims
     */
    private function consume(string $challenge, string $step): array
    {
        try {
            $claims = $this->signer->verify($challenge);
        } catch (InvalidTokenException) {
            throw new PasskeyException(PasskeyException::CHALLENGE, 'The challenge was not issued here, or it expired.');
        }
        $nonce = $claims->claim('n');
        if ($claims->subject !== $step || !is_string($nonce) || $nonce === '') {
            throw new PasskeyException(PasskeyException::CHALLENGE, 'The challenge was issued for another step.');
        }

        $key = 'zana.passkey.' . hash('xxh128', $nonce);
        if ($this->cache instanceof AtomicCacheInterface) {
            $first = $this->cache->add($key, true, $this->timeout);
        } else {
            $first = !$this->cache->has($key) && $this->cache->set($key, true, $this->timeout);
        }
        if (!$first) {
            throw new PasskeyException(PasskeyException::REPLAYED, 'The challenge was used already.');
        }

        return $claims->claims;
    }

    /**
     * @param list<PasskeyCredential> $credentials
     *
     * @return list<array{type: string, id: string, transports?: list<string>}>
     */
    private static function descriptors(array $credentials): array
    {
        return array_map(static fn (PasskeyCredential $c): array => ['type' => 'public-key', 'id' => $c->idText()] + ($c->transports === [] ? [] : ['transports' => $c->transports]), $credentials);
    }

    private static function userHash(string $identifier): string
    {
        return Base64Url::encode(hash('sha256', 'zana.passkey.user|' . $identifier, true));
    }

    private static function name(string $name): string
    {
        $name = trim((string) preg_replace('/[\p{C}\s]+/u', ' ', $name));
        $name = (string) preg_replace('/^(.{0,100}).*$/us', '$1', $name);

        return $name === '' ? 'Passkey' : $name;
    }
}
