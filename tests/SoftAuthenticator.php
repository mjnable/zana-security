<?php

declare(strict_types=1);

namespace Zana\Security\Tests;

use Zana\Security\Passkey\Internal\Base64Url;
use Zana\Security\Passkey\Internal\Bytes;

/**
 * A software authenticator and browser for the passkey tests (FE-87): it makes a real key pair (ES256, EdDSA or
 * RS256), answers registration and sign-in options as navigator.credentials does, signs, and returns what
 * PublicKeyCredential.toJSON() gives. $tamper changes what it sends, to play an attacker.
 */
final class SoftAuthenticator
{
    public const int UP = 0x01;
    public const int UV = 0x04;
    public const int BE = 0x08;
    public const int BS = 0x10;
    public const int AT = 0x40;
    public const int ED = 0x80;

    public string $credentialId;

    public string $userHandle = '';

    public int $counter = 0;

    /** @var array<int, mixed> */
    public array $coseKey;

    private mixed $privateKey;

    public function __construct(
        public string $algorithm = 'es256',
        public string $origin = 'https://example.com',
        public string $rpId = 'example.com',
        public int $flags = self::UP | self::UV | self::BE | self::BS,
        public int $step = 0,
    ) {
        $this->credentialId = random_bytes(32);
        switch ($algorithm) {
            case 'es256':
                $key = self::newKey(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
                assert($key !== false);
                $details = openssl_pkey_get_details($key);
                assert(is_array($details));
                $ec = $details['ec'];
                $this->privateKey = $key;
                $this->coseKey = [1 => 2, 3 => -7, -1 => 1, -2 => new Bytes(str_pad($ec['x'], 32, "\x00", STR_PAD_LEFT)), -3 => new Bytes(str_pad($ec['y'], 32, "\x00", STR_PAD_LEFT))];
                break;
            case 'rs256':
            case 'rs1024':
                $key = self::newKey(['private_key_bits' => $algorithm === 'rs256' ? 2048 : 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
                assert($key !== false);
                $details = openssl_pkey_get_details($key);
                assert(is_array($details));
                $rsa = $details['rsa'];
                $this->privateKey = $key;
                $this->coseKey = [1 => 3, 3 => -257, -1 => new Bytes($rsa['n']), -2 => new Bytes($rsa['e'])];
                break;
            case 'eddsa':
                $pair = sodium_crypto_sign_keypair();
                $this->privateKey = sodium_crypto_sign_secretkey($pair);
                $this->coseKey = [1 => 1, 3 => -8, -1 => 6, -2 => new Bytes(sodium_crypto_sign_publickey($pair))];
                break;
            default:
                throw new \InvalidArgumentException($algorithm);
        }
    }

    /**
     * Answer registration options.
     *
     * @param array<string, mixed> $options
     * @param array<string, mixed> $tamper type, origin, crossOrigin, rpId, flags, challenge, coseKey, credentialId,
     *        fmt, authDataTail
     *
     * @return array<string, mixed>
     */
    public function create(array $options, array $tamper = []): array
    {
        $this->userHandle = (string) Base64Url::decode($options['user']['id']);
        $clientData = $this->clientData('webauthn.create', $options['challenge'], $tamper);
        $credentialId = $tamper['credentialId'] ?? $this->credentialId;
        $authData = hash('sha256', $tamper['rpId'] ?? $this->rpId, true)
            . pack('C', ($tamper['flags'] ?? $this->flags) | self::AT)
            . pack('N', $this->counter)
            . str_repeat("\x00", 16)
            . pack('n', strlen($credentialId)) . $credentialId
            . self::cbor($tamper['coseKey'] ?? $this->coseKey)
            . ($tamper['authDataTail'] ?? '');
        $attestation = self::cbor(['fmt' => $tamper['fmt'] ?? 'none', 'attStmt' => new \stdClass(), 'authData' => new Bytes($authData)]);

        return [
            'id' => Base64Url::encode($this->credentialId),
            'rawId' => Base64Url::encode($this->credentialId),
            'type' => 'public-key',
            'authenticatorAttachment' => 'platform',
            'clientExtensionResults' => new \stdClass(),
            'response' => [
                'clientDataJSON' => Base64Url::encode($clientData),
                'attestationObject' => Base64Url::encode($attestation),
                'transports' => ['internal', 'hybrid'],
            ],
        ];
    }

    /**
     * Answer sign-in options; the counter goes up by $step (0: a synced passkey).
     *
     * @param array<string, mixed> $options
     * @param array<string, mixed> $tamper type, origin, crossOrigin, rpId, flags, challenge, counter, userHandle,
     *        signature, clientDataAfterSigning
     *
     * @return array<string, mixed>
     */
    public function get(array $options, array $tamper = []): array
    {
        $this->counter += $this->step;
        $clientData = $this->clientData('webauthn.get', $options['challenge'], $tamper);
        $authData = hash('sha256', $tamper['rpId'] ?? $this->rpId, true)
            . pack('C', $tamper['flags'] ?? $this->flags)
            . pack('N', $tamper['counter'] ?? $this->counter);
        $signature = $tamper['signature'] ?? $this->sign($authData . hash('sha256', $clientData, true));
        if (isset($tamper['clientDataAfterSigning'])) {
            $clientData = $this->clientData('webauthn.get', $options['challenge'], $tamper['clientDataAfterSigning']);
        }

        return [
            'id' => Base64Url::encode($this->credentialId),
            'rawId' => Base64Url::encode($this->credentialId),
            'type' => 'public-key',
            'authenticatorAttachment' => 'platform',
            'clientExtensionResults' => new \stdClass(),
            'response' => [
                'clientDataJSON' => Base64Url::encode($clientData),
                'authenticatorData' => Base64Url::encode($authData),
                'signature' => Base64Url::encode($signature),
                'userHandle' => array_key_exists('userHandle', $tamper) ? $tamper['userHandle'] : Base64Url::encode($this->userHandle),
            ],
        ];
    }

    /**
     * A new key pair. On Windows OpenSSL needs a configuration file: the one PHP ships, when none is set.
     *
     * @param array<string, mixed> $options
     */
    private static function newKey(array $options): \OpenSSLAsymmetricKey|false
    {
        $key = openssl_pkey_new($options);
        if ($key === false) {
            while (openssl_error_string() !== false) {
            }
            $config = dirname(PHP_BINARY) . '/extras/ssl/openssl.cnf';
            $key = is_file($config) ? openssl_pkey_new($options + ['config' => $config]) : false;
        }

        return $key;
    }

    public function sign(string $data): string
    {
        if ($this->algorithm === 'eddsa') {
            assert(is_string($this->privateKey) && $this->privateKey !== '');

            return sodium_crypto_sign_detached($data, $this->privateKey);
        }
        assert($this->privateKey instanceof \OpenSSLAsymmetricKey);
        openssl_sign($data, $signature, $this->privateKey, OPENSSL_ALGO_SHA256);

        return (string) $signature;
    }

    /**
     * @param array<string, mixed> $tamper
     */
    private function clientData(string $type, string $challenge, array $tamper): string
    {
        $data = ['type' => $tamper['type'] ?? $type, 'challenge' => $tamper['challenge'] ?? $challenge, 'origin' => $tamper['origin'] ?? $this->origin, 'crossOrigin' => $tamper['crossOrigin'] ?? false, ...$tamper['extra'] ?? []];

        return (string) json_encode($data, JSON_UNESCAPED_SLASHES);
    }

    /**
     * CBOR of ints, texts, Bytes, lists, maps (an array with keys, or an object), false, true and null.
     */
    public static function cbor(mixed $value): string
    {
        $head = static function (int $major, int $argument): string {
            return match (true) {
                $argument < 24 => pack('C', $major << 5 | $argument),
                $argument < 0x100 => pack('CC', $major << 5 | 24, $argument),
                $argument < 0x10000 => pack('Cn', $major << 5 | 25, $argument),
                $argument < 0x100000000 => pack('CN', $major << 5 | 26, $argument),
                default => pack('CJ', $major << 5 | 27, $argument),
            };
        };

        return match (true) {
            is_int($value) && $value >= 0 => $head(0, $value),
            is_int($value) => $head(1, -1 - $value),
            $value instanceof Bytes => $head(2, strlen($value->value)) . $value->value,
            is_string($value) => $head(3, strlen($value)) . $value,
            $value === false => "\xf4",
            $value === true => "\xf5",
            $value === null => "\xf6",
            $value instanceof \stdClass => self::cbor((array) $value === [] ? new CborMap([]) : new CborMap((array) $value)),
            $value instanceof CborMap => $head(5, count($value->entries)) . implode('', array_map(static fn (int|string $k, mixed $v): string => self::cbor($k) . self::cbor($v), array_keys($value->entries), $value->entries)),
            is_array($value) && array_is_list($value) => $head(4, count($value)) . implode('', array_map(self::cbor(...), $value)),
            is_array($value) => self::cbor(new CborMap($value)),
            default => throw new \InvalidArgumentException(get_debug_type($value)),
        };
    }
}

/**
 * A CBOR map, even when its keys are 0, 1, 2…
 */
final readonly class CborMap
{
    /**
     * @param array<int|string, mixed> $entries
     */
    public function __construct(public array $entries)
    {
    }
}
