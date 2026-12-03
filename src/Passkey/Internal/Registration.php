<?php

declare(strict_types=1);

namespace Zana\Security\Passkey\Internal;

/**
 * A registration that passed Ceremony's checks.
 *
 * @internal
 */
final readonly class Registration
{
    public function __construct(
        public AuthenticatorData $data,
        public CoseKey $key,
        public string $publicKey,
    ) {
    }
}
