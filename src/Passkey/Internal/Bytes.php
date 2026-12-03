<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

/**
 * A CBOR byte string, kept apart from a text string.
 *
 * @internal
 */
final readonly class Bytes
{
    public function __construct(public string $value)
    {
    }
}
