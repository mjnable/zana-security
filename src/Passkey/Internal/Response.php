<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

use Zana\Security\Passkey\PasskeyException;

/**
 * What the browser sent: PublicKeyCredential.toJSON(), as passkeys.js posts it. Only its shape is checked here;
 * Ceremony checks what it says.
 *
 * @internal
 */
final readonly class Response
{
    /** A form field or JSON body larger than this is not a browser's answer. */
    public const int MAX_JSON = 65_536;

    /**
     * @param array<string, mixed> $clientData
     * @param list<string> $transports
     */
    private function __construct(
        public string $id,
        public string $clientDataJson,
        public array $clientData,
        public string $challenge,
        public ?string $attestationObject,
        public ?string $authenticatorData,
        public ?string $signature,
        public ?string $userHandle,
        public array $transports,
    ) {
    }

    /**
     * @param array<mixed>|string $input The JSON text, or it decoded
     */
    public static function parse(array|string $input): self
    {
        if (is_string($input)) {
            if (strlen($input) > self::MAX_JSON) {
                throw self::malformed('the response is too large');
            }
            try {
                $input = json_decode($input, true, 8, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                throw self::malformed('the response is not JSON');
            }
        }
        if (!is_array($input) || ($input['type'] ?? null) !== 'public-key' || !is_array($input['response'] ?? null)) {
            throw self::malformed('the response is not a public key credential');
        }
        $response = $input['response'];
        $id = self::bytes($input, 'rawId', 1023);
        if (Base64Url::decode($input['id'] ?? null) !== $id) {
            throw self::malformed('its id and rawId differ');
        }

        $clientDataJson = self::bytes($response, 'clientDataJSON', 8192);
        try {
            $clientData = json_decode($clientDataJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw self::malformed('the client data is not JSON');
        }
        if (!is_array($clientData) || !is_string($clientData['type'] ?? null) || !is_string($clientData['origin'] ?? null)) {
            throw self::malformed('the client data has no type or origin');
        }
        $challenge = Base64Url::decode($clientData['challenge'] ?? null);
        if ($challenge === null || $challenge === '') {
            throw self::malformed('the client data has no challenge');
        }

        $transports = [];
        foreach (is_array($response['transports'] ?? null) ? $response['transports'] : [] as $transport) {
            if (is_string($transport) && preg_match('/^[a-z-]{1,16}$/D', $transport) === 1 && count($transports) < 8) {
                $transports[] = $transport;
            }
        }
        $userHandle = $response['userHandle'] ?? null;

        /** @var array<string, mixed> $clientData */
        return new self(
            $id,
            $clientDataJson,
            $clientData,
            $challenge,
            array_key_exists('attestationObject', $response) ? self::bytes($response, 'attestationObject', 32_768) : null,
            array_key_exists('authenticatorData', $response) ? self::bytes($response, 'authenticatorData', 4096) : null,
            array_key_exists('signature', $response) ? self::bytes($response, 'signature', 1024) : null,
            $userHandle === null || $userHandle === '' ? null : self::bytes($response, 'userHandle', 64),
            array_values(array_unique($transports)),
        );
    }

    /**
     * @param array<mixed> $from
     */
    private static function bytes(array $from, string $field, int $max): string
    {
        $bytes = Base64Url::decode($from[$field] ?? null);
        if ($bytes === null || $bytes === '' || strlen($bytes) > $max) {
            throw self::malformed("{$field} is missing, not base64url, or longer than {$max} bytes");
        }

        return $bytes;
    }

    private static function malformed(string $why): PasskeyException
    {
        return new PasskeyException(PasskeyException::MALFORMED, "The passkey response is not valid: {$why}.");
    }
}
