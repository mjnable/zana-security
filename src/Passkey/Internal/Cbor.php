<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

use Zana\Security\Passkey\PasskeyException;

/**
 * The part of CBOR (RFC 8949) that WebAuthn uses: integers, byte and text strings, arrays, maps, false, true and
 * null, with definite lengths. Anything else is refused: tags, floats, indefinite lengths, a length past the end, a
 * text that is not UTF-8, a repeated map key, nesting deeper than 8.
 *
 * @internal
 */
final class Cbor
{
    private const int MAX_DEPTH = 8;

    /**
     * The one item that fills $bytes.
     */
    public static function decode(string $bytes): mixed
    {
        [$value, $end] = self::decodeAt($bytes, 0);
        if ($end !== strlen($bytes)) {
            throw self::malformed('bytes after the end');
        }

        return $value;
    }

    /**
     * The item that starts at $offset, and the offset after it.
     *
     * @return array{mixed, int}
     */
    public static function decodeAt(string $bytes, int $offset): array
    {
        return self::item($bytes, $offset, 0);
    }

    /**
     * @return array{mixed, int}
     */
    private static function item(string $bytes, int $offset, int $depth): array
    {
        if ($depth > self::MAX_DEPTH) {
            throw self::malformed('nested too deep');
        }
        if ($offset >= strlen($bytes)) {
            throw self::malformed('it ends early');
        }
        $initial = ord($bytes[$offset++]);
        $major = $initial >> 5;
        $info = $initial & 0x1f;

        if ($major === 7) {
            return match ($info) {
                20 => [false, $offset],
                21 => [true, $offset],
                22 => [null, $offset],
                default => throw self::malformed('an unsupported simple value or float'),
            };
        }
        [$argument, $offset] = self::argument($bytes, $offset, $info);

        switch ($major) {
            case 0:
                return [$argument, $offset];
            case 1:
                return [-1 - $argument, $offset];
            case 2:
            case 3:
                if ($argument > strlen($bytes) - $offset) {
                    throw self::malformed('a string longer than the data');
                }
                $string = substr($bytes, $offset, $argument);
                if ($major === 3 && preg_match('//u', $string) !== 1) {
                    throw self::malformed('a text string that is not UTF-8');
                }

                return [$major === 2 ? new Bytes($string) : $string, $offset + $argument];
            case 4:
                // Every item takes at least one byte: a count past the data is refused before any loop.
                if ($argument > strlen($bytes) - $offset) {
                    throw self::malformed('an array longer than the data');
                }
                $list = [];
                for ($i = 0; $i < $argument; $i++) {
                    [$list[], $offset] = self::item($bytes, $offset, $depth + 1);
                }

                return [$list, $offset];
            case 5:
                if ($argument > intdiv(strlen($bytes) - $offset, 2)) {
                    throw self::malformed('a map longer than the data');
                }
                $map = [];
                for ($i = 0; $i < $argument; $i++) {
                    [$key, $offset] = self::item($bytes, $offset, $depth + 1);
                    if (!is_int($key) && !is_string($key)) {
                        throw self::malformed('a map key that is not an integer or a text');
                    }
                    if (array_key_exists($key, $map)) {
                        throw self::malformed('a repeated map key');
                    }
                    [$map[$key], $offset] = self::item($bytes, $offset, $depth + 1);
                }

                return [$map, $offset];
            default:
                throw self::malformed('a tag');
        }
    }

    /**
     * @return array{int, int}
     */
    private static function argument(string $bytes, int $offset, int $info): array
    {
        if ($info < 24) {
            return [$info, $offset];
        }
        $size = match ($info) {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            default => throw self::malformed($info === 31 ? 'an indefinite length' : 'a reserved length'),
        };
        if ($size > strlen($bytes) - $offset) {
            throw self::malformed('it ends early');
        }
        $value = 0;
        for ($i = 0; $i < $size; $i++) {
            if ($value > (PHP_INT_MAX >> 8)) {
                throw self::malformed('an integer too large');
            }
            $value = ($value << 8) | ord($bytes[$offset + $i]);
        }

        return [$value, $offset + $size];
    }

    private static function malformed(string $why): PasskeyException
    {
        return new PasskeyException(PasskeyException::MALFORMED, "The passkey data is not valid CBOR: {$why}.");
    }
}
