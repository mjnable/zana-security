<?php

declare(strict_types=1);

namespace Zana\Security\Session;

use Zana\Security\UserInterface;

/**
 * What SessionLogin::start() and completeSecondFactor() did (2.16): signed
 * the user in, asks for a second-factor code, or failed. A device token is
 * set when the user asked to remember the device: put it in a cookie.
 */
final readonly class LoginResult
{
    public const string SIGNED_IN = 'signed_in';

    public const string SECOND_FACTOR_REQUIRED = 'second_factor_required';

    public const string FAILED = 'failed';

    /** A second factor: a code from the authenticator app, or a recovery code. */
    public const string TOTP = 'totp';

    /** A second factor (2.41): one of the user's passkeys. */
    public const string PASSKEY = 'passkey';

    /**
     * @param string|null $knownDevice After a sign-in (2.28), a token for a "known device" cookie: sent back to
     *        SessionLogin::start(), it lets this browser sign in to this login while others are locked out of it
     * @param list<string> $secondFactors When a second factor is required (2.41), what the user may give:
     *        self::TOTP (a code from the app or a recovery code), self::PASSKEY, or both
     * @param string|null $failure Why a passkey was refused (2.41): a PasskeyException reason, for the logs only;
     *        show the user a general message
     */
    public function __construct(
        public string $status,
        public ?UserInterface $user = null,
        #[\SensitiveParameter] public ?string $deviceToken = null,
        #[\SensitiveParameter] public ?string $knownDevice = null,
        public array $secondFactors = [],
        public ?string $failure = null,
    ) {
    }

    public function signedIn(): bool
    {
        return $this->status === self::SIGNED_IN;
    }

    public function needsSecondFactor(): bool
    {
        return $this->status === self::SECOND_FACTOR_REQUIRED;
    }
}
