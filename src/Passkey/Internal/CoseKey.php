<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

use Zana\Security\Passkey\PasskeyException;

/**
 * A credential's public key, as COSE (RFC 9053) gives it: ES256 on P-256, RS256 of 2048 to 8192 bits, or EdDSA on
 * Ed25519. Any other algorithm, curve or size is refused.
 *
 * @internal
 */
final readonly class CoseKey
{
    public const int ES256 = -7;

    public const int EDDSA = -8;

    public const int RS256 = -257;

    /**
     * What the options ask for, in the order of preference: EdDSA only when PHP has sodium.
     *
     * @return list<int>
     */
    public static function algorithms(): array
    {
        return function_exists('sodium_crypto_sign_verify_detached') ? [self::ES256, self::EDDSA, self::RS256] : [self::ES256, self::RS256];
    }

    /** SubjectPublicKeyInfo of a P-256 key, up to the uncompressed point. */
    private const string P256_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';

    /**
     * @param string $key PEM for openssl (ES256, RS256), the raw 32 bytes for sodium (EdDSA)
     */
    private function __construct(public int $algorithm, private string $key)
    {
    }

    public static function fromCbor(string $bytes): self
    {
        $map = Cbor::decode($bytes);
        if (!is_array($map) || array_is_list($map) && $map !== []) {
            throw self::refused(PasskeyException::MALFORMED, 'The public key is not a COSE key.');
        }

        return self::fromMap($map);
    }

    /**
     * @param array<int|string, mixed> $map
     */
    public static function fromMap(array $map): self
    {
        $kty = $map[1] ?? null;
        $alg = $map[3] ?? null;
        $bytes = static fn (int $label): ?string => ($map[$label] ?? null) instanceof Bytes ? $map[$label]->value : null;

        if ($kty === 2 && $alg === self::ES256) {
            $x = $bytes(-2);
            $y = $bytes(-3);
            if (($map[-1] ?? null) !== 1 || $x === null || $y === null || strlen($x) !== 32 || strlen($y) !== 32) {
                throw self::refused(PasskeyException::ALGORITHM, 'An ES256 key must be on P-256, with 32-byte coordinates.');
            }
            $pem = self::pem((string) hex2bin(self::P256_PREFIX) . "\x04" . $x . $y);
            // OpenSSL refuses a point that is not on the curve.
            if (openssl_pkey_get_public($pem) === false) {
                while (openssl_error_string() !== false) {
                }
                throw self::refused(PasskeyException::ALGORITHM, 'The ES256 key is not a point of P-256.');
            }

            return new self(self::ES256, $pem);
        }

        if ($kty === 1 && $alg === self::EDDSA && in_array(self::EDDSA, self::algorithms(), true)) {
            $x = $bytes(-2);
            if (($map[-1] ?? null) !== 6 || $x === null || strlen($x) !== 32) {
                throw self::refused(PasskeyException::ALGORITHM, 'An EdDSA key must be on Ed25519, of 32 bytes.');
            }

            return new self(self::EDDSA, $x);
        }

        if ($kty === 3 && $alg === self::RS256) {
            $n = ltrim($bytes(-1) ?? '', "\x00");
            $e = ltrim($bytes(-2) ?? '', "\x00");
            if (strlen($n) < 256 || strlen($n) > 1024 || $e === '' || strlen($e) > 8 || (ord($e[strlen($e) - 1]) & 1) === 0 || $e === "\x01") {
                throw self::refused(PasskeyException::ALGORITHM, 'An RS256 key must have a modulus of 2048 to 8192 bits and an odd exponent above 1.');
            }
            $rsaKey = self::der(0x30, self::integer($n) . self::integer($e));
            $algorithm = self::der(0x30, self::der(0x06, (string) hex2bin('2a864886f70d010101')) . "\x05\x00");
            $pem = self::pem(self::der(0x30, $algorithm . self::der(0x03, "\x00" . $rsaKey)));
            if (openssl_pkey_get_public($pem) === false) {
                while (openssl_error_string() !== false) {
                }
                throw self::refused(PasskeyException::ALGORITHM, 'The RS256 key cannot be read.');
            }

            return new self(self::RS256, $pem);
        }

        throw self::refused(PasskeyException::ALGORITHM, 'The passkey uses an algorithm this application does not accept: only ES256, EdDSA and RS256.');
    }

    /**
     * Whether $signature is this key's signature of $data.
     */
    public function verify(string $data, string $signature): bool
    {
        if ($this->algorithm === self::EDDSA) {
            $key = $this->key;
            if (strlen($signature) !== 64 || $key === '') {
                return false;
            }
            try {
                return sodium_crypto_sign_verify_detached($signature, $data, $key);
            } catch (\SodiumException) {
                return false;
            }
        }

        // 1 is a valid signature; 0 a wrong one, -1 or false one that cannot be read.
        $valid = openssl_verify($data, $signature, $this->key, OPENSSL_ALGO_SHA256) === 1;
        while (openssl_error_string() !== false) {
        }

        return $valid;
    }

    private static function integer(string $unsigned): string
    {
        return self::der(0x02, (ord($unsigned[0]) & 0x80) !== 0 ? "\x00" . $unsigned : $unsigned);
    }

    private static function der(int $tag, string $content): string
    {
        $length = strlen($content);
        if ($length < 0x80) {
            return pack('CC', $tag, $length) . $content;
        }
        $bytes = ltrim(pack('N', $length), "\x00");

        return pack('CC', $tag, 0x80 | strlen($bytes)) . $bytes . $content;
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function refused(string $reason, string $message): PasskeyException
    {
        return new PasskeyException($reason, $message);
    }
}
