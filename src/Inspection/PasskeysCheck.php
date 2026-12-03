<?php

declare(strict_types=1);

namespace Zana\Security\Inspection;

use Zana\Configuration\ConfigurationInterface;
use Zana\Core\ApplicationInterface;
use Zana\Core\Inspection\ApplicationCheck;
use Zana\Core\Inspection\Finding;
use Zana\Core\Inspection\Severity;
use Zana\Security\Passkey\PasskeyStoreInterface;
use Zana\Security\SecurityServiceProvider;

/**
 * security.passkeys (2.41, FE-87), when passkeys have a store: the relying party and the origins can work. An error
 * for each that cannot:
 *
 * - no relying party (security.passkeys.rp_id, or app.url's host), or one that is an IP address;
 * - no origin (security.passkeys.origins, or app.url);
 * - an origin that is not HTTPS, except localhost: browsers refuse passkeys there, and a page served over HTTP can
 *   be changed on its way;
 * - an origin whose host is neither the relying party nor under it: browsers refuse it.
 */
final readonly class PasskeysCheck implements ApplicationCheck
{
    public function findings(ApplicationInterface $application): array
    {
        $container = $application->container();
        $config = $container->get(ConfigurationInterface::class);
        assert($config instanceof ConfigurationInterface);
        if (!$container->has(PasskeyStoreInterface::class) && !$config->has('security.passkeys.store')) {
            return [];
        }

        [$rpId, $origins] = SecurityServiceProvider::relyingParty($config);
        $hint = "Set app.url to the site's HTTPS address, or security.passkeys.rp_id (the domain, e.g. example.com) and security.passkeys.origins (e.g. ['https://example.com']).";
        $findings = [];
        $error = static function (string $message) use (&$findings, $hint): void {
            $findings[] = new Finding('security.passkeys', Severity::Error, $message, hint: $hint, security: true);
        };

        if ($rpId === '' || filter_var(trim($rpId, '[]'), FILTER_VALIDATE_IP) !== false) {
            $error($rpId === '' ? 'Passkeys have no relying party: neither security.passkeys.rp_id nor app.url is set.' : "The passkeys' relying party is an IP address ({$rpId}): browsers accept only a domain.");
        }
        if ($origins === []) {
            $error('Passkeys have no origin: neither security.passkeys.origins nor app.url is set.');
        }
        foreach ($origins as $origin) {
            $parts = parse_url($origin);
            $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
            $host = is_array($parts) ? strtolower((string) ($parts['host'] ?? '')) : '';
            $local = $host === 'localhost' || str_ends_with($host, '.localhost');
            if ($host === '' || isset($parts['path']) && $parts['path'] !== '/' || isset($parts['query']) || isset($parts['user'])) {
                $error("The passkey origin {$origin} is not an origin: a scheme and a host, e.g. https://example.com.");
            } elseif ($scheme !== 'https' && !($scheme === 'http' && $local)) {
                $error("The passkey origin {$origin} is not HTTPS: browsers refuse passkeys there, except on localhost.");
            } elseif ($rpId !== '' && $host !== strtolower($rpId) && !str_ends_with($host, '.' . strtolower($rpId))) {
                $error("The passkey origin {$origin} is not on the relying party {$rpId} or under it: browsers refuse it.");
            }
        }

        return $findings;
    }
}
