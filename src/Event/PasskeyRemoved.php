<?php

declare(strict_types=1);

namespace Zana\Security\Event;

/**
 * A user's passkey was removed (FE-87). $credentialId is base64url.
 */
final readonly class PasskeyRemoved implements SecurityEvent
{
    public function __construct(
        public string $userId,
        public string $credentialId,
    ) {
    }

    public function action(): string
    {
        return 'security.passkey_removed';
    }
}
