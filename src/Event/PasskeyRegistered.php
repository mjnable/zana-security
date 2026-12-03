<?php

declare(strict_types=1);

namespace Zana\Security\Event;

/**
 * A user registered a passkey (FE-87). $credentialId is base64url.
 */
final readonly class PasskeyRegistered implements SecurityEvent
{
    public function __construct(
        public string $userId,
        public string $credentialId,
        public string $name = '',
    ) {
    }

    public function action(): string
    {
        return 'security.passkey_registered';
    }
}
