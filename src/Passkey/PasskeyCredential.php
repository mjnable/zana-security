<?php

declare(strict_types=1);

namespace Zana\Security\Passkey;

use Zana\Security\Passkey\Internal\Base64Url;

/**
 * A registered passkey (FE-87): its public key and what is known about it. Nothing in it is secret.
 *
 * - $id and $userHandle are raw bytes; idText() gives the id for a form or a URL.
 * - $signCount is the authenticator's counter at the last sign-in; a passkey synced between devices keeps it at 0.
 * - $backupEligible and $backedUp tell a synced passkey (the phone's keychain) from one bound to a security key.
 */
final readonly class PasskeyCredential
{
    /**
     * @param string $id The credential id, raw bytes
     * @param string $userHandle The user's WebAuthn handle, raw bytes: random, the same for all of a user's passkeys
     * @param string $publicKey The COSE public key, raw bytes
     * @param list<string> $transports How the browser reaches it: internal, hybrid, usb, nfc, ble
     * @param string $aaguid The authenticator model's id, 16 raw bytes (zeros when the authenticator hides it)
     * @param string $name What the user calls it, e.g. "iPhone"
     */
    public function __construct(
        public string $id,
        public string $userId,
        public string $userHandle,
        public string $publicKey,
        public int $signCount,
        public bool $backupEligible,
        public bool $backedUp,
        public array $transports,
        public string $aaguid,
        public string $name,
        public int $createdAt,
        public ?int $lastUsedAt = null,
    ) {
    }

    /**
     * The id as base64url, as the browser shows it: for a form field, a URL, or Passkeys::remove().
     */
    public function idText(): string
    {
        return Base64Url::encode($this->id);
    }

    /**
     * The authenticator model's id as a UUID, e.g. to show the maker's name from a list of AAGUIDs.
     */
    public function aaguidText(): string
    {
        $hex = bin2hex(str_pad($this->aaguid, 16, "\x00"));

        return implode('-', [substr($hex, 0, 8), substr($hex, 8, 4), substr($hex, 12, 4), substr($hex, 16, 4), substr($hex, 20)]);
    }
}
