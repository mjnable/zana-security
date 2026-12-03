<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

/**
 * Base64url without padding, as WebAuthn's JSON uses it; decoding refuses anything else.
 *
 * @internal
 */
final class Base64Url
{
    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * The bytes, or null when the text is not base64url (padding is tolerated, nothing else).
     */
    public static function decode(mixed $text): ?string
    {
        if (!is_string($text) || preg_match('/^[A-Za-z0-9_-]*={0,2}$/D', $text) !== 1) {
            return null;
        }
        $text = rtrim($text, '=');
        if (strlen($text) % 4 === 1) {
            return null;
        }
        $bytes = base64_decode(strtr($text, '-_', '+/'), true);

        return $bytes === false ? null : $bytes;
    }
}
