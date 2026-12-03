<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

use Zana\Security\Passkey\PasskeyException;

/**
 * The checks of a registration (WebAuthn §7.1) and a sign-in (§7.2) that do not depend on what is stored: the step,
 * the origin, the relying party, the user's presence and verification, the key and the signature. The challenge is
 * the caller's to check, before.
 *
 * Attestation is not checked: the options ask for none, and the application trusts no authenticator maker, so the
 * attestation statement is read past and never trusted.
 *
 * @internal
 */
final readonly class Ceremony
{
    /** @var list<string> */
    private array $origins;

    /**
     * @param list<string> $origins The pages that may ask, e.g. https://example.com
     */
    public function __construct(private string $rpId, array $origins)
    {
        $this->origins = array_map(self::origin(...), $origins);
    }

    public function registration(Response $response): Registration
    {
        $this->clientData($response, 'webauthn.create');
        if ($response->attestationObject === null) {
            throw new PasskeyException(PasskeyException::MALFORMED, 'The registration has no attestation object.');
        }
        $attestation = Cbor::decode($response->attestationObject);
        if (!is_array($attestation) || !is_string($attestation['fmt'] ?? null) || !is_array($attestation['attStmt'] ?? null) || !($attestation['authData'] ?? null) instanceof Bytes) {
            throw new PasskeyException(PasskeyException::MALFORMED, 'The attestation object lacks its format, statement or authenticator data.');
        }
        $data = AuthenticatorData::parse($attestation['authData']->value);
        $this->authenticatorData($data);
        if ($data->credentialId === null || $data->publicKey === null || $data->aaguid === null) {
            throw new PasskeyException(PasskeyException::MALFORMED, 'The registration has no credential.');
        }
        if (!hash_equals($data->credentialId, $response->id)) {
            throw new PasskeyException(PasskeyException::MALFORMED, 'The credential id differs from the one in the authenticator data.');
        }

        return new Registration($data, CoseKey::fromCbor($data->publicKey), $data->publicKey);
    }

    public function assertion(Response $response, CoseKey $key): AuthenticatorData
    {
        $this->clientData($response, 'webauthn.get');
        if ($response->authenticatorData === null || $response->signature === null) {
            throw new PasskeyException(PasskeyException::MALFORMED, 'The sign-in has no authenticator data or signature.');
        }
        $data = AuthenticatorData::parse($response->authenticatorData);
        $this->authenticatorData($data);
        if ($data->credentialId !== null) {
            throw new PasskeyException(PasskeyException::MALFORMED, 'A sign-in does not carry a new credential.');
        }
        if (!$key->verify($response->authenticatorData . hash('sha256', $response->clientDataJson, true), $response->signature)) {
            throw new PasskeyException(PasskeyException::SIGNATURE, 'The signature does not match the passkey.');
        }

        return $data;
    }

    private function clientData(Response $response, string $type): void
    {
        if ($response->clientData['type'] !== $type) {
            throw new PasskeyException(PasskeyException::CHALLENGE, "The response is not for this step ({$type}).");
        }
        // Exactly as the browser serialises an origin: lower case, no path, no trailing slash. Only the configured
        // origins are normalised, never what the browser sent.
        $origin = $response->clientData['origin'];
        if (!is_string($origin) || !in_array($origin, $this->origins, true)) {
            throw new PasskeyException(PasskeyException::ORIGIN, 'The page that asked is not one of security.passkeys.origins.');
        }
        if (($response->clientData['crossOrigin'] ?? false) !== false) {
            throw new PasskeyException(PasskeyException::ORIGIN, 'The page that asked was framed by another site.');
        }
    }

    private function authenticatorData(AuthenticatorData $data): void
    {
        if (!hash_equals(hash('sha256', $this->rpId, true), $data->rpIdHash)) {
            throw new PasskeyException(PasskeyException::RELYING_PARTY, 'The passkey is for another relying party.');
        }
        if (!$data->userPresent || !$data->userVerified) {
            throw new PasskeyException(PasskeyException::USER_VERIFICATION, 'The authenticator did not verify the user.');
        }
    }

    private static function origin(string $origin): string
    {
        return strtolower(rtrim($origin, '/'));
    }
}
