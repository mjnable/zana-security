<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

use Zana\Security\Passkey\PasskeyException;

/**
 * The authenticator data (WebAuthn §6.1): the relying party's hash, the flags, the signature counter, and on
 * registration the new credential. Every byte must be accounted for.
 *
 * @internal
 */
final readonly class AuthenticatorData
{
    private const int USER_PRESENT = 0x01;

    private const int USER_VERIFIED = 0x04;

    private const int BACKUP_ELIGIBLE = 0x08;

    private const int BACKED_UP = 0x10;

    private const int ATTESTED_CREDENTIAL = 0x40;

    private const int EXTENSIONS = 0x80;

    private const int MAX_CREDENTIAL_ID = 1023;

    private function __construct(
        public string $rpIdHash,
        public bool $userPresent,
        public bool $userVerified,
        public bool $backupEligible,
        public bool $backedUp,
        public int $signCount,
        public ?string $aaguid,
        public ?string $credentialId,
        public ?string $publicKey,
    ) {
    }

    public static function parse(string $bytes): self
    {
        if (strlen($bytes) < 37) {
            throw self::malformed('it is shorter than 37 bytes');
        }
        $flags = ord($bytes[32]);
        $counter = unpack('N', substr($bytes, 33, 4));
        $offset = 37;
        $aaguid = $credentialId = $publicKey = null;

        if (($flags & self::ATTESTED_CREDENTIAL) !== 0) {
            if (strlen($bytes) < $offset + 18) {
                throw self::malformed('the credential data ends early');
            }
            $aaguid = substr($bytes, $offset, 16);
            $length = (ord($bytes[$offset + 16]) << 8) | ord($bytes[$offset + 17]);
            $offset += 18;
            if ($length === 0 || $length > self::MAX_CREDENTIAL_ID || strlen($bytes) < $offset + $length) {
                throw self::malformed('the credential id has no valid length');
            }
            $credentialId = substr($bytes, $offset, $length);
            $offset += $length;
            [, $end] = Cbor::decodeAt($bytes, $offset);
            $publicKey = substr($bytes, $offset, $end - $offset);
            $offset = $end;
        }
        if (($flags & self::EXTENSIONS) !== 0) {
            [$extensions, $offset] = Cbor::decodeAt($bytes, $offset);
            if (!is_array($extensions)) {
                throw self::malformed('the extensions are not a map');
            }
        }
        if ($offset !== strlen($bytes)) {
            throw self::malformed('bytes after the end');
        }
        $backupEligible = ($flags & self::BACKUP_ELIGIBLE) !== 0;
        $backedUp = ($flags & self::BACKED_UP) !== 0;
        if ($backedUp && !$backupEligible) {
            throw self::malformed('it is backed up but not eligible for backup');
        }

        return new self(
            substr($bytes, 0, 32),
            ($flags & self::USER_PRESENT) !== 0,
            ($flags & self::USER_VERIFIED) !== 0,
            $backupEligible,
            $backedUp,
            is_array($counter) ? (int) $counter[1] : 0,
            $aaguid,
            $credentialId,
            $publicKey,
        );
    }

    private static function malformed(string $why): PasskeyException
    {
        return new PasskeyException(PasskeyException::MALFORMED, "The authenticator data is not valid: {$why}.");
    }
}
