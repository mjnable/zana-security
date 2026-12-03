<?php

declare(strict_types=1);

namespace Zana\Security\Passkey;

use Zana\Security\SecurityException;

/**
 * A passkey registration or sign-in was refused (FE-87). $reason says why, for logs and tests; show the user a
 * general message, never the reason.
 */
final class PasskeyException extends SecurityException
{
    /** The response is not what a browser sends: JSON, base64url, CBOR or authenticator data. */
    public const string MALFORMED = 'malformed';

    /** The challenge is not one this application issued for this step, or it expired. */
    public const string CHALLENGE = 'challenge';

    /** The challenge was used already. */
    public const string REPLAYED = 'replayed';

    /** The page that asked is not one of security.passkeys.origins, or it was framed by another site. */
    public const string ORIGIN = 'origin';

    /** The passkey was made for another relying party (security.passkeys.rp_id). */
    public const string RELYING_PARTY = 'relying_party';

    /** The authenticator did not confirm the user's presence and identity (fingerprint, face, PIN). */
    public const string USER_VERIFICATION = 'user_verification';

    /** The key's algorithm or parameters are not accepted: ES256 (P-256), RS256 (2048 bits or more), EdDSA (Ed25519). */
    public const string ALGORITHM = 'algorithm';

    /** The signature does not match the stored public key. */
    public const string SIGNATURE = 'signature';

    /** The passkey is not registered, or not to this user. */
    public const string UNKNOWN_CREDENTIAL = 'unknown_credential';

    /** The passkey is registered already. */
    public const string DUPLICATE = 'duplicate';

    /** The signature counter did not go up: the authenticator may have been cloned. */
    public const string COUNTER = 'counter';

    /** Another sign-in with the same passkey was recorded at the same moment. */
    public const string CONFLICT = 'conflict';

    public function __construct(public readonly string $reason, string $message)
    {
        parent::__construct($message);
    }
}
