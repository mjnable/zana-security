<?php

declare(strict_types=1);

namespace Zana\Security;

use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;
use Zana\Configuration\ConfigurationInterface;
use Zana\Console\ConsoleKernel;
use Zana\Container\Contracts\ServiceCollectionInterface;
use Zana\Container\Contracts\ServiceResolverInterface;
use Zana\Core\ServiceProvider;
use Zana\Core\Inspection\ApplicationCheck;
use Zana\Database\ConnectionInterface;
use Zana\Security\Console\ExposureCommand;
use Zana\Security\Inspection\ExposureCheck;
use Zana\Security\Inspection\RoleAssignmentsCheck;
use Zana\Security\Bot\BotVerifierInterface;
use Zana\Security\Inspection\AtomicCacheCheck;
use Zana\Security\Inspection\BotVerificationCheck;
use Zana\Security\Inspection\SpamRulesCheck;
use Zana\Security\Middleware\BotVerificationMiddleware;
use Zana\Security\Middleware\SpamGuardMiddleware;
use Zana\Security\Spam\SpamGuard;
use Zana\Security\Spam\SpamRuleInterface;
use Zana\Security\Inspection\RouteAccessCheck;
use Zana\Security\Inspection\TwoFactorCheck;
use Zana\Security\Internal\MissingCache;
use Zana\Security\Middleware\AuthenticationMiddleware;
use Zana\Security\Middleware\AuthorizationMiddleware;
use Zana\Security\Middleware\CsrfMiddleware;
use Zana\Security\Middleware\RateLimitMiddleware;
use Zana\Security\Console\InstallPasskeysCommand;
use Zana\Security\Inspection\PasskeysCheck;
use Zana\Security\Passkey\DatabasePasskeyStore;
use Zana\Security\Passkey\Passkeys;
use Zana\Security\Passkey\PasskeyStoreInterface;
use Zana\Security\RateLimit\RateLimiter;
use Zana\Security\Session\KnownDevice;
use Zana\Security\Session\KnownDeviceMiddleware;
use Zana\Security\Session\SessionAuthenticationMiddleware;
use Zana\Security\RoleAssignment\DatabaseRoleAssignmentStore;
use Zana\Security\RoleAssignment\RoleAssignments;
use Zana\Security\RoleAssignment\RoleAssignmentStoreInterface;
use Zana\Security\RoleAssignment\ScopeHierarchyInterface;
use Zana\Security\Session\SessionLogin;
use Zana\Security\TwoFactor\OneTimeCodes;
use Zana\Security\TwoFactor\Totp;
use Zana\Security\TwoFactor\TwoFactor;
use Zana\Session\SessionContext;
use Zana\Session\SessionInterface;

/**
 * Registers the hasher, the token signer (secret from security.secret), the
 * authorizer (security.roles, security.hierarchy, security.policies), the
 * scoped SecurityContext, CSRF tokens (security.csrf.lifetime,
 * security.csrf.single_use, which needs a PSR-16 cache) and the middleware.
 *
 * Second factors (2.16): TwoFactor (scoped; the user provider implements
 * TwoFactorUserProviderInterface; security.two_factor.key, .issuer,
 * .max_attempts, .window, .remember_days), OneTimeCodes
 * (security.one_time_codes.max_issues, .window) and the
 * security.two_factor_key check.
 *
 * Scoped roles (2.17): the role assignment store is the application's
 * RoleAssignmentStoreInterface, or DatabaseRoleAssignmentStore when
 * security.role_assignments is "database" (table
 * security.role_assignments_table); the Authorizer counts its roles, and a
 * registered ScopeHierarchyInterface gives scopes their parents.
 * RoleAssignments (scoped) changes them; the security.role_assignments
 * check reads the table.
 *
 * What is exposed (2.23, FE-68 layer 4): security:exposure, with
 * mj-zana/console, writes security/exposure.json, who may reach each route;
 * the security.exposure check reports a route that is new or whose access
 * changed since.
 *
 * Passkeys (2.41, FE-87): Passkeys (scoped), on the application's
 * PasskeyStoreInterface or, with security.passkeys.store "database",
 * DatabasePasskeyStore (table security.passkeys.table); security.passkeys.rp_id,
 * .origins (both from app.url by default), .rp_name, .timeout and
 * .second_factor; security:install-passkeys and the security.passkeys check.
 *
 * Policies are resolved from the container when registered there, otherwise
 * created without arguments. AuthenticationMiddleware needs the application's
 * UserProviderInterface.
 */
final class SecurityServiceProvider extends ServiceProvider
{
    public function register(ServiceCollectionInterface $services): void
    {
        $services
            ->singleton(PasswordHasher::class, static function (ServiceResolverInterface $r): PasswordHasher {
                /** @var array<string, int> $options */
                $options = $r->get(ConfigurationInterface::class)->array('security.password_options', []);

                return new PasswordHasher($options);
            })->uses(ConfigurationInterface::class)
            ->singleton(TokenSigner::class, static function (ServiceResolverInterface $r): TokenSigner {
                $config = $r->get(ConfigurationInterface::class);
                if (!$config->has('security.secret')) {
                    throw new SecurityException('Set security.secret (at least ' . TokenSigner::MIN_SECRET_LENGTH . ' bytes, e.g. from the environment) to issue or verify tokens.');
                }

                return new TokenSigner($config->string('security.secret'));
            })->uses(ConfigurationInterface::class)
            ->singleton(Authorizer::class, static function (ServiceResolverInterface $r): Authorizer {
                $config = $r->get(ConfigurationInterface::class);
                /** @var array<string, list<string>> $roles */
                $roles = $config->array('security.roles', []);
                /** @var array<string, list<string>> $hierarchy */
                $hierarchy = $config->array('security.hierarchy', []);

                $policies = [];
                foreach ($config->array('security.policies', []) as $class) {
                    if (!is_string($class) || !is_a($class, PolicyInterface::class, true)) {
                        throw new SecurityException('security.policies must list classes implementing ' . PolicyInterface::class . '; got ' . get_debug_type($class) . '.');
                    }
                    $policies[] = $r->has($class) ? $r->get($class) : new $class();
                }

                $scopes = $r->has(ScopeHierarchyInterface::class) ? $r->get(ScopeHierarchyInterface::class) : null;

                return new Authorizer($roles, $hierarchy, $policies, self::assignmentStore($r), $scopes instanceof ScopeHierarchyInterface ? $scopes : null);
            })->uses(ConfigurationInterface::class, RoleAssignmentStoreInterface::class, ScopeHierarchyInterface::class, ConnectionInterface::class)
            ->scoped(RoleAssignments::class, static function (ServiceResolverInterface $r): RoleAssignments {
                $store = self::assignmentStore($r) ?? throw new SecurityException('Role assignments need a store: set security.role_assignments to "database" (with mj-zana/database), or register a ' . RoleAssignmentStoreInterface::class . '.');
                $context = $r->get(SecurityContext::class);
                assert($context instanceof SecurityContext);

                return new RoleAssignments($store, self::events($r), $context);
            })->uses(RoleAssignmentStoreInterface::class, ConnectionInterface::class, ConfigurationInterface::class, EventDispatcherInterface::class, SecurityContext::class)
            ->singleton(RoleAssignmentsCheck::class, static fn (ServiceResolverInterface $r): RoleAssignmentsCheck => new RoleAssignmentsCheck(static fn (): ?RoleAssignmentStoreInterface => self::assignmentStore($r)))
            ->uses(RoleAssignmentStoreInterface::class, ConnectionInterface::class, ConfigurationInterface::class)
            ->tag(ApplicationCheck::TAG, RoleAssignmentsCheck::class)
            ->scoped(SecurityContext::class)
            ->scoped(AuthenticationMiddleware::class, static fn (ServiceResolverInterface $r): AuthenticationMiddleware => new AuthenticationMiddleware(
                $r->get(TokenSigner::class),
                $r->get(UserProviderInterface::class),
                $r->get(SecurityContext::class),
            ))->uses(TokenSigner::class, UserProviderInterface::class, SecurityContext::class)
            ->scoped(AuthorizationMiddleware::class, static fn (ServiceResolverInterface $r): AuthorizationMiddleware => new AuthorizationMiddleware(
                $r->get(SecurityContext::class),
                $r->get(Authorizer::class),
            ))->uses(SecurityContext::class, Authorizer::class)
            ->singleton(CsrfTokens::class, static function (ServiceResolverInterface $r): CsrfTokens {
                $config = $r->get(ConfigurationInterface::class);
                $cache = $r->has(CacheInterface::class) ? $r->get(CacheInterface::class) : null;

                return new CsrfTokens(
                    $r->get(TokenSigner::class),
                    $cache instanceof CacheInterface ? $cache : null,
                    $config->int('security.csrf.lifetime', 7200),
                    $config->bool('security.csrf.single_use', false),
                    $config->int('security.csrf.minimum_age', 0),
                    $config->has('security.csrf.honeypot') ? $config->string('security.csrf.honeypot') : null,
                    binding: $r->get(CsrfBinding::class),
                );
            })->uses(ConfigurationInterface::class, CacheInterface::class, TokenSigner::class, CsrfBinding::class)
            // 2.28: tokens tied to the visitor's session, opt-in.
            ->singleton(CsrfBinding::class, static fn (ServiceResolverInterface $r): CsrfBinding => new CsrfBinding(
                $r->get(ConfigurationInterface::class)->bool('security.csrf.bind_to_session', false),
            ))->uses(ConfigurationInterface::class)
            ->scoped(CsrfMiddleware::class, static function (ServiceResolverInterface $r): CsrfMiddleware {
                $config = $r->get(ConfigurationInterface::class);
                $tokens = $r->get(CsrfTokens::class);
                $binding = $r->get(CsrfBinding::class);
                assert($tokens instanceof CsrfTokens && $binding instanceof CsrfBinding);
                $sessions = class_exists(SessionContext::class) && $r->has(SessionContext::class) ? $r->get(SessionContext::class) : null;
                $session = $sessions instanceof SessionContext ? static fn (): ?SessionInterface => $sessions->has() ? $sessions->session() : null : null;

                return new CsrfMiddleware($tokens, $config->has('security.csrf.spam_redirect') ? $config->string('security.csrf.spam_redirect') : null, $binding, $session);
            })->uses(ConfigurationInterface::class, CsrfTokens::class, CsrfBinding::class)
            ->singleton(RateLimiter::class, static fn (ServiceResolverInterface $r): RateLimiter => new RateLimiter(self::cache($r, 'Rate limiting')))->uses(CacheInterface::class)
            ->scoped(RateLimitMiddleware::class, static function (ServiceResolverInterface $r): RateLimitMiddleware {
                $limiter = $r->get(RateLimiter::class);
                $context = $r->get(SecurityContext::class);
                assert($limiter instanceof RateLimiter && $context instanceof SecurityContext);

                return new RateLimitMiddleware($limiter, $context);
            })->uses(RateLimiter::class, SecurityContext::class)
            // 2.24, FE-63: spam rules per form. Scoped, so an application's rule may use scoped services.
            ->scoped(SpamGuard::class, static function (ServiceResolverInterface $r): SpamGuard {
                $config = $r->get(ConfigurationInterface::class);
                $cache = $r->has(CacheInterface::class) ? $r->get(CacheInterface::class) : null;
                assert($config instanceof ConfigurationInterface);

                return new SpamGuard(
                    $config->array('security.spam.forms', []),
                    $cache instanceof CacheInterface ? $cache : null,
                    static function (string $class) use ($r): SpamRuleInterface {
                        $rule = $r->has($class) ? $r->get($class) : new $class();
                        assert($rule instanceof SpamRuleInterface);

                        return $rule;
                    },
                    logger: $r->has(LoggerInterface::class) && ($logger = $r->get(LoggerInterface::class)) instanceof LoggerInterface ? $logger : null,
                );
            })->uses(ConfigurationInterface::class, CacheInterface::class, LoggerInterface::class)
            ->scoped(SpamGuardMiddleware::class, static function (ServiceResolverInterface $r): SpamGuardMiddleware {
                $config = $r->get(ConfigurationInterface::class);
                $guard = $r->get(SpamGuard::class);
                $context = $r->get(SecurityContext::class);
                assert($config instanceof ConfigurationInterface && $guard instanceof SpamGuard && $context instanceof SecurityContext);

                return new SpamGuardMiddleware(
                    $guard,
                    $config->has('security.csrf.honeypot') ? $config->string('security.csrf.honeypot') : null,
                    $config->has('security.csrf.spam_redirect') ? $config->string('security.csrf.spam_redirect') : null,
                    $context,
                    self::events($r),
                );
            })->uses(ConfigurationInterface::class, SpamGuard::class, SecurityContext::class, EventDispatcherInterface::class)
            ->singleton(SpamRulesCheck::class)
            ->tag(ApplicationCheck::TAG, SpamRulesCheck::class)
            // 2.25, FE-64: bot verification; the verifier is the application's or mj-zana/captcha's.
            ->scoped(BotVerificationMiddleware::class, static function (ServiceResolverInterface $r): BotVerificationMiddleware {
                $config = $r->get(ConfigurationInterface::class);
                assert($config instanceof ConfigurationInterface);
                $verifier = $r->has(BotVerifierInterface::class) ? $r->get(BotVerifierInterface::class) : null;
                $hostnames = array_values(array_map(static fn (mixed $h): string => strtolower((string) $h), array_filter($config->array('security.bot.hostnames', []), is_string(...))));
                $logger = $r->has(LoggerInterface::class) ? $r->get(LoggerInterface::class) : null;

                return new BotVerificationMiddleware(
                    $verifier instanceof BotVerifierInterface ? $verifier : null,
                    $hostnames,
                    $config->get('security.bot.on_unavailable', 'refuse') === 'allow' ? 'allow' : 'refuse',
                    self::events($r),
                    $logger instanceof LoggerInterface ? $logger : null,
                );
            })->uses(ConfigurationInterface::class, BotVerifierInterface::class, EventDispatcherInterface::class, LoggerInterface::class)
            ->singleton(BotVerificationCheck::class)
            ->tag(ApplicationCheck::TAG, BotVerificationCheck::class)
            // 2.26, S34, S35: limits and single-use tokens hold under concurrency only on an atomic cache.
            ->singleton(AtomicCacheCheck::class)
            ->tag(ApplicationCheck::TAG, AtomicCacheCheck::class)
            // Scoped, so the user provider may be scoped like other repositories (FE-40)
            ->scoped(PasswordResetTokens::class, static function (ServiceResolverInterface $r): PasswordResetTokens {
                $signer = $r->get(TokenSigner::class);
                $users = $r->get(PasswordUserProviderInterface::class);
                assert($signer instanceof TokenSigner && $users instanceof PasswordUserProviderInterface);

                return new PasswordResetTokens($signer, self::cache($r, 'Password reset tokens'), $users, $r->get(ConfigurationInterface::class)->int('security.password_reset.lifetime', 3600), self::events($r));
            })->uses(TokenSigner::class, CacheInterface::class, PasswordUserProviderInterface::class, ConfigurationInterface::class, EventDispatcherInterface::class)
            // Scoped, as the user provider may be (FE-40)
            ->scoped(TwoFactor::class, static function (ServiceResolverInterface $r): TwoFactor {
                $config = $r->get(ConfigurationInterface::class);
                $users = $r->has(PasswordUserProviderInterface::class) ? $r->get(PasswordUserProviderInterface::class) : null;
                if (!$users instanceof TwoFactorUserProviderInterface) {
                    throw new SecurityException('Second factors need a user provider (PasswordUserProviderInterface) that implements ' . TwoFactorUserProviderInterface::class . '.');
                }
                $signer = $r->get(TokenSigner::class);
                $limiter = $r->has(CacheInterface::class) ? $r->get(RateLimiter::class) : null;
                assert($config instanceof ConfigurationInterface && $signer instanceof TokenSigner);

                return new TwoFactor(
                    $users,
                    $config->has('security.two_factor.key') ? $config->string('security.two_factor.key') : '',
                    $signer,
                    new Totp(),
                    $limiter instanceof RateLimiter ? $limiter : null,
                    self::events($r),
                    $config->string('security.two_factor.issuer', $config->string('app.name', 'Zana')),
                    $config->int('security.two_factor.max_attempts', 5),
                    $config->int('security.two_factor.window', 900),
                    $config->int('security.two_factor.remember_days', 30),
                );
            })->uses(ConfigurationInterface::class, PasswordUserProviderInterface::class, TokenSigner::class, RateLimiter::class, EventDispatcherInterface::class)
            ->singleton(OneTimeCodes::class, static function (ServiceResolverInterface $r): OneTimeCodes {
                $config = $r->get(ConfigurationInterface::class);
                $limiter = $r->has(CacheInterface::class) ? $r->get(RateLimiter::class) : null;
                assert($config instanceof ConfigurationInterface);
                // Codes live minutes: security.secret may key them when there is no two-factor key.
                $key = $config->has('security.two_factor.key') ? $config->string('security.two_factor.key') : ($config->has('security.secret') ? $config->string('security.secret') : '');

                return new OneTimeCodes(
                    self::cache($r, 'One-time codes'),
                    $key,
                    $limiter instanceof RateLimiter ? $limiter : null,
                    $config->int('security.one_time_codes.max_issues', 5),
                    $config->int('security.one_time_codes.window', 3600),
                );
            })->uses(ConfigurationInterface::class, CacheInterface::class, RateLimiter::class)
            ->singleton(TwoFactorCheck::class)
            ->tag(ApplicationCheck::TAG, TwoFactorCheck::class)
            // 2.41, FE-87: passkeys, when there is a store. Scoped, as the store and the user provider may be.
            ->scoped(Passkeys::class, static fn (ServiceResolverInterface $r): Passkeys => self::passkeys($r)
                ?? throw new SecurityException('Passkeys need a store: set security.passkeys.store to "database" (with mj-zana/database), or register a ' . PasskeyStoreInterface::class . '.'))
            ->uses(PasskeyStoreInterface::class, ConnectionInterface::class, ConfigurationInterface::class, UserProviderInterface::class, PasswordUserProviderInterface::class, TokenSigner::class, CacheInterface::class, EventDispatcherInterface::class)
            ->singleton(PasskeysCheck::class)
            ->tag(ApplicationCheck::TAG, PasskeysCheck::class)
            // 2.21, FE-68: who may reach each route. It reads the router only when mj-zana/routing is installed.
            ->singleton(RouteAccessCheck::class)
            ->tag(ApplicationCheck::TAG, RouteAccessCheck::class)
            // 2.23, FE-68 layer 4: the routes against the reviewed list, security/exposure.json.
            ->singleton(ExposureCheck::class)
            ->tag(ApplicationCheck::TAG, ExposureCheck::class);

        if (class_exists(ConsoleKernel::class)) {
            $services->singleton(ExposureCommand::class)->tag(ConsoleKernel::TAG, ExposureCommand::class);
            $services->singleton(InstallPasskeysCommand::class)->tag(ConsoleKernel::TAG, InstallPasskeysCommand::class);
        }

        if (interface_exists(SessionInterface::class)) {
            $services
                ->scoped(SessionLogin::class, static function (ServiceResolverInterface $r): SessionLogin {
                    $config = $r->get(ConfigurationInterface::class);
                    $users = $r->get(PasswordUserProviderInterface::class);
                    $hasher = $r->get(PasswordHasher::class);
                    $session = $r->get(SessionInterface::class);
                    $context = $r->get(SecurityContext::class);
                    $limiter = $r->has(CacheInterface::class) ? $r->get(RateLimiter::class) : null;
                    assert($users instanceof PasswordUserProviderInterface && $hasher instanceof PasswordHasher && $session instanceof SessionInterface && $context instanceof SecurityContext);

                    // A user provider that can hold second factors gets them checked: a password alone never signs such a user in.
                    $twoFactor = $users instanceof TwoFactorUserProviderInterface ? $r->get(TwoFactor::class) : null;

                    $signer = $r->get(TokenSigner::class);
                    assert($signer instanceof TokenSigner);

                    return new SessionLogin(
                        $users,
                        $hasher,
                        $session,
                        $context,
                        $limiter instanceof RateLimiter ? $limiter : null,
                        $config->int('security.login.max_attempts', 5),
                        $config->int('security.login.window', 900),
                        self::events($r),
                        $twoFactor instanceof TwoFactor ? $twoFactor : null,
                        // 2.28: the limit per login from every address, and the "known device" cookie's token.
                        maxAttemptsPerLogin: $config->has('security.login.max_attempts_per_login') ? $config->int('security.login.max_attempts_per_login') : null,
                        knownDevices: $signer,
                        knownDeviceLifetime: $config->int('security.login.known_device_days', 90) * 86_400,
                        device: $r->get(KnownDevice::class),
                        // 2.41, FE-87: passkeys, when there is a store.
                        passkeys: self::passkeys($r),
                        passkeySecondFactor: $config->bool('security.passkeys.second_factor', false),
                    );
                })->uses(ConfigurationInterface::class, PasswordUserProviderInterface::class, PasswordHasher::class, SessionInterface::class, SecurityContext::class, RateLimiter::class, EventDispatcherInterface::class, TwoFactor::class, TokenSigner::class, KnownDevice::class, PasskeyStoreInterface::class, ConnectionInterface::class, UserProviderInterface::class, CacheInterface::class)
                // 2.31: the "known device" cookie, read and set around the sign-in routes.
                ->scoped(KnownDevice::class)
                ->scoped(KnownDeviceMiddleware::class, static function (ServiceResolverInterface $r): KnownDeviceMiddleware {
                    $config = $r->get(ConfigurationInterface::class);
                    $device = $r->get(KnownDevice::class);
                    assert($device instanceof KnownDevice);

                    return new KnownDeviceMiddleware(
                        $device,
                        $config->string('security.login.known_device_cookie', KnownDeviceMiddleware::DEFAULT_COOKIE),
                        $config->int('security.login.known_device_days', 90) * 86_400,
                    );
                })->uses(ConfigurationInterface::class, KnownDevice::class)
                ->scoped(SessionAuthenticationMiddleware::class, static function (ServiceResolverInterface $r): SessionAuthenticationMiddleware {
                    $config = $r->get(ConfigurationInterface::class);
                    $sessions = $r->get(SessionContext::class);
                    $users = $r->has(UserProviderInterface::class) ? $r->get(UserProviderInterface::class) : $r->get(PasswordUserProviderInterface::class);
                    $context = $r->get(SecurityContext::class);
                    assert($sessions instanceof SessionContext && $users instanceof UserProviderInterface && $context instanceof SecurityContext);

                    $passwords = $r->has(PasswordUserProviderInterface::class) ? $r->get(PasswordUserProviderInterface::class) : null;

                    return new SessionAuthenticationMiddleware($sessions, $users, $context, $config->has('security.login.path') ? $config->string('security.login.path') : null, $passwords instanceof PasswordUserProviderInterface ? $passwords : null);
                })->uses(ConfigurationInterface::class, SessionContext::class, UserProviderInterface::class, PasswordUserProviderInterface::class, SecurityContext::class);
        }
    }

    /**
     * The application's cache; without one, a stand-in that fails when used, not when the service is created (2.9).
     */
    private static function cache(ServiceResolverInterface $resolver, string $feature): CacheInterface
    {
        if (!$resolver->has(CacheInterface::class)) {
            return new MissingCache($feature);
        }
        $cache = $resolver->get(CacheInterface::class);
        assert($cache instanceof CacheInterface);

        return $cache;
    }

    /**
     * The application's RoleAssignmentStoreInterface, else the database store when
     * security.role_assignments is "database", else none (2.17).
     */
    private static function assignmentStore(ServiceResolverInterface $resolver): ?RoleAssignmentStoreInterface
    {
        if ($resolver->has(RoleAssignmentStoreInterface::class)) {
            $store = $resolver->get(RoleAssignmentStoreInterface::class);
            assert($store instanceof RoleAssignmentStoreInterface);

            return $store;
        }
        $config = $resolver->get(ConfigurationInterface::class);
        assert($config instanceof ConfigurationInterface);
        if (!$config->has('security.role_assignments')) {
            return null;
        }
        if ($config->string('security.role_assignments') !== 'database' || !interface_exists(ConnectionInterface::class)) {
            throw new SecurityException('security.role_assignments must be "database" (with mj-zana/database); or register a ' . RoleAssignmentStoreInterface::class . '.');
        }
        $connection = $resolver->get(ConnectionInterface::class);
        assert($connection instanceof ConnectionInterface);

        return new DatabaseRoleAssignmentStore($connection, $config->string('security.role_assignments_table', DatabaseRoleAssignmentStore::TABLE));
    }

    /**
     * The application's PasskeyStoreInterface, else the database store when security.passkeys.store is "database",
     * else none (2.41).
     */
    public static function passkeyStore(ServiceResolverInterface $resolver): ?PasskeyStoreInterface
    {
        if ($resolver->has(PasskeyStoreInterface::class)) {
            $store = $resolver->get(PasskeyStoreInterface::class);
            assert($store instanceof PasskeyStoreInterface);

            return $store;
        }
        $config = $resolver->get(ConfigurationInterface::class);
        assert($config instanceof ConfigurationInterface);
        if (!$config->has('security.passkeys.store')) {
            return null;
        }
        if ($config->string('security.passkeys.store') !== 'database' || !interface_exists(ConnectionInterface::class)) {
            throw new SecurityException('security.passkeys.store must be "database" (with mj-zana/database); or register a ' . PasskeyStoreInterface::class . '.');
        }
        $connection = $resolver->get(ConnectionInterface::class);
        assert($connection instanceof ConnectionInterface);

        return new DatabasePasskeyStore($connection, $config->string('security.passkeys.table', DatabasePasskeyStore::TABLE));
    }

    /**
     * Passkeys on the store, when there is one (2.41). The relying party and the origin come from app.url unless
     * security.passkeys.rp_id and security.passkeys.origins say otherwise.
     */
    private static function passkeys(ServiceResolverInterface $resolver): ?Passkeys
    {
        $store = self::passkeyStore($resolver);
        if ($store === null) {
            return null;
        }
        $config = $resolver->get(ConfigurationInterface::class);
        $users = $resolver->has(UserProviderInterface::class) ? $resolver->get(UserProviderInterface::class) : $resolver->get(PasswordUserProviderInterface::class);
        $signer = $resolver->get(TokenSigner::class);
        assert($config instanceof ConfigurationInterface && $users instanceof UserProviderInterface && $signer instanceof TokenSigner);
        [$rpId, $origins] = self::relyingParty($config);

        return new Passkeys(
            $store,
            $users,
            $signer,
            self::cache($resolver, 'Passkeys'),
            $rpId,
            $config->string('security.passkeys.rp_name', $config->string('app.name', 'Zana')),
            $origins,
            self::events($resolver),
            $config->int('security.passkeys.timeout', 300),
        );
    }

    /**
     * The relying party id and the origins: security.passkeys.rp_id and .origins, or app.url's host and origin.
     *
     * @return array{string, list<string>}
     */
    public static function relyingParty(ConfigurationInterface $config): array
    {
        $url = $config->has('app.url') ? $config->string('app.url') : '';
        $parts = parse_url($url);
        $host = is_array($parts) ? strtolower((string) ($parts['host'] ?? '')) : '';
        $origin = $host === '' ? '' : strtolower((string) ($parts['scheme'] ?? 'https')) . '://' . $host . (isset($parts['port']) ? ':' . $parts['port'] : '');

        $origins = $config->has('security.passkeys.origins')
            ? array_values(array_map(strval(...), array_filter($config->array('security.passkeys.origins'), is_string(...))))
            : ($origin === '' ? [] : [$origin]);

        return [$config->has('security.passkeys.rp_id') ? strtolower($config->string('security.passkeys.rp_id')) : $host, $origins];
    }

    /**
     * The application's event dispatcher, when mj-zana/events (or another PSR-14 dispatcher) is registered (2.15).
     */
    private static function events(ServiceResolverInterface $resolver): ?EventDispatcherInterface
    {
        $events = $resolver->has(EventDispatcherInterface::class) ? $resolver->get(EventDispatcherInterface::class) : null;

        return $events instanceof EventDispatcherInterface ? $events : null;
    }

    public function origin(): string
    {
        return 'package:mj-zana/security';
    }
}
