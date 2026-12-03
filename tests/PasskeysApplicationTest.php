<?php

declare(strict_types=1);

namespace Zana\Security\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\ApplicationTester;
use Zana\Cache\CacheServiceProvider;
use Zana\Console\ConsoleKernel;
use Zana\Console\ConsoleServiceProvider;
use Zana\Container\Contracts\ServiceCollectionInterface;
use Zana\Core\Application;
use Zana\Core\ApplicationInterface;
use Zana\Core\Inspection\ApplicationCheck;
use Zana\Core\Inspection\Finding;
use Zana\Database\ConnectionFactory;
use Zana\Database\ConnectionInterface;
use Zana\Security\Inspection\AtomicCacheCheck;
use Zana\Security\Inspection\PasskeysCheck;
use Zana\Security\Passkey\DatabasePasskeyStore;
use Zana\Security\Passkey\Passkeys;
use Zana\Security\Passkey\PasskeysMigration;
use Zana\Security\Passkey\PasskeyStoreInterface;
use Zana\Security\PasswordHasher;
use Zana\Security\PasswordUserProviderInterface;
use Zana\Security\SecurityException;
use Zana\Security\SecurityServiceProvider;
use Zana\Security\Session\LoginResult;
use Zana\Security\Session\SessionLogin;
use Zana\Session\Session;
use Zana\Session\SessionContext;
use Zana\Session\SessionServiceProvider;

/**
 * FE-87 in an application: the provider builds Passkeys on the application's store or on the database, from app.url;
 * SessionLogin gets them; `check` refuses an origin that cannot work; security:install-passkeys writes the migration.
 */
final class PasskeysApplicationTest extends TestCase
{
    public function testWithoutAStoreThereAreNoPasskeysAndNothingToCheck(): void
    {
        $app = $this->app(['app.url' => 'http://example.com']);
        $this->assertSame([], $this->findings($app), 'not asked for: no store, no finding');

        $scope = $app->container()->createScope();
        try {
            $scope->get(Passkeys::class);
            $this->fail('built without a store');
        } catch (\Throwable $e) {
            $this->assertStringContainsString('security.passkeys.store', self::cause($e)->getMessage());
        } finally {
            $scope->dispose();
        }
    }

    public function testThePasskeysOfTheApplicationsStoreTakeTheirSiteFromAppUrl(): void
    {
        $app = $this->app(['app.url' => 'https://billets.example.cd/admin', 'app.name' => 'Billets RDC'], new MemoryPasskeyStore());
        $this->assertSame([], $this->findings($app));

        $scope = $app->container()->createScope();
        $passkeys = $scope->get(Passkeys::class);
        $this->assertInstanceOf(Passkeys::class, $passkeys);
        $users = $scope->get(PasswordUserProviderInterface::class);
        assert($users instanceof PasskeyUsers);
        $options = $passkeys->registrationOptions($users->users['ada'], 'ada');
        $this->assertSame(['id' => 'billets.example.cd', 'name' => 'Billets RDC'], $options['rp']);

        $device = new SoftAuthenticator(origin: 'https://billets.example.cd', rpId: 'billets.example.cd');
        $passkeys->register($users->users['ada'], $device->create($options));
        $this->assertSame('ada', $passkeys->authenticate($device->get($passkeys->authenticationOptions()))->identifier());
        $scope->dispose();
    }

    public function testSessionLoginGetsThePasskeysAndTheSecondFactorSetting(): void
    {
        $store = new MemoryPasskeyStore();
        $app = $this->app(['app.url' => 'https://example.com', 'security.passkeys.second_factor' => true], $store, session: true);
        $scope = $app->container()->createScope();
        $scope->get(SessionContext::class)->set(new Session());
        $passkeys = $scope->get(Passkeys::class);
        $login = $scope->get(SessionLogin::class);
        assert($passkeys instanceof Passkeys && $login instanceof SessionLogin);
        $users = $scope->get(PasswordUserProviderInterface::class);
        assert($users instanceof PasskeyUsers);

        $device = new SoftAuthenticator();
        $passkeys->register($users->users['ada'], $device->create($passkeys->registrationOptions($users->users['ada'], 'ada')));
        $this->assertSame([LoginResult::PASSKEY], $login->start('ada@example.com', 'secret-pass')->secondFactors);
        $this->assertTrue($login->completeSecondFactorWithPasskey($device->get($login->secondFactorPasskeyOptions() ?? []))->signedIn());
        $this->assertTrue($login->signInWithPasskey($device->get($passkeys->authenticationOptions()))->signedIn());
        $scope->dispose();
    }

    public function testTheDatabaseStore(): void
    {
        $db = ConnectionFactory::create(['driver' => 'sqlite', 'database' => ':memory:']);
        (new PasskeysMigration('staff_passkeys'))->up($db->schema());
        $app = $this->app(['app.url' => 'https://example.com', 'security.passkeys.store' => 'database', 'security.passkeys.table' => 'staff_passkeys'], connection: $db);
        $this->assertSame([], $this->findings($app));

        $scope = $app->container()->createScope();
        $passkeys = $scope->get(Passkeys::class);
        $users = $scope->get(PasswordUserProviderInterface::class);
        assert($passkeys instanceof Passkeys && $users instanceof PasskeyUsers);
        $device = new SoftAuthenticator('eddsa');
        $passkeys->register($users->users['grace'], $device->create($passkeys->registrationOptions($users->users['grace'], 'grace')));
        $this->assertSame(1, $db->table('staff_passkeys')->count());
        $scope->dispose();

        $this->assertInstanceOf(DatabasePasskeyStore::class, SecurityServiceProvider::passkeyStore($app->container()));
        $wrong = $this->app(['app.url' => 'https://example.com', 'security.passkeys.store' => 'redis'], connection: $db);
        try {
            SecurityServiceProvider::passkeyStore($wrong->container());
            $this->fail('an unknown store');
        } catch (SecurityException $e) {
            $this->assertStringContainsString('"database"', $e->getMessage());
        }
    }

    /**
     * @return array<string, array{array<string, mixed>, list<string>}>
     */
    public static function sites(): array
    {
        return [
            'HTTPS' => [['app.url' => 'https://example.com'], []],
            'HTTPS with a port' => [['app.url' => 'https://example.com:8443'], []],
            'localhost over HTTP' => [['app.url' => 'http://localhost:8080'], []],
            'a .localhost name over HTTP' => [['app.url' => 'http://shop.localhost'], []],
            'a subdomain under the relying party' => [['security.passkeys.rp_id' => 'example.com', 'security.passkeys.origins' => ['https://example.com', 'https://admin.example.com']], []],
            'HTTP' => [['app.url' => 'http://example.com'], ['not HTTPS']],
            '127.0.0.1' => [['app.url' => 'http://127.0.0.1:8080'], ['IP address', 'not HTTPS']],
            'nothing set' => [[], ['no relying party', 'no origin']],
            'another site' => [['security.passkeys.rp_id' => 'example.com', 'security.passkeys.origins' => ['https://example.org']], ['not on the relying party']],
            'a lookalike' => [['security.passkeys.rp_id' => 'example.com', 'security.passkeys.origins' => ['https://evilexample.com']], ['not on the relying party']],
            'a path' => [['security.passkeys.rp_id' => 'example.com', 'security.passkeys.origins' => ['https://example.com/admin']], ['not an origin']],
        ];
    }

    /**
     * @param array<string, mixed> $config
     * @param list<string> $expected
     */
    #[DataProvider('sites')]
    public function testCheckRefusesASiteWherePasskeysCannotWork(array $config, array $expected): void
    {
        $findings = (new PasskeysCheck())->findings($this->app($config, new MemoryPasskeyStore()));
        $this->assertCount(count($expected), $findings, implode("\n", array_map(static fn (Finding $f): string => $f->message, $findings)));
        foreach ($expected as $i => $words) {
            $this->assertSame(['security.passkeys', 'error'], [$findings[$i]->id, $findings[$i]->severity->value]);
            $this->assertStringContainsString($words, $findings[$i]->message);
        }
    }

    public function testTheAtomicCacheCheckCountsThePasskeyChallenges(): void
    {
        $app = $this->app(['app.url' => 'https://example.com'], new MemoryPasskeyStore(), cache: new ArrayCache());
        $findings = (new AtomicCacheCheck())->findings($app);
        $this->assertCount(1, $findings);
        $this->assertStringContainsString('single-use passkey challenges', $findings[0]->message);
    }

    public function testInstallWritesTheMigrationOnce(): void
    {
        $base = sys_get_temp_dir() . '/zana-passkeys-' . bin2hex(random_bytes(4));
        mkdir($base);
        try {
            $app = Application::configure($base)->withEnvironment('testing')
                ->withConfiguration(['security.secret' => str_repeat('s', 32)])
                ->withProviders(ConsoleServiceProvider::class, SecurityServiceProvider::class)
                ->build();
            $kernel = $app->container()->get(ConsoleKernel::class);
            assert($kernel instanceof ConsoleKernel);
            $console = $kernel->application();
            $console->setAutoExit(false);
            $tester = new ApplicationTester($console);

            $this->assertSame(0, $tester->run(['command' => 'security:install-passkeys']));
            $files = glob("{$base}/database/migrations/*_create_passkeys_table.php") ?: [];
            $this->assertCount(1, $files);
            $this->assertInstanceOf(PasskeysMigration::class, require $files[0]);

            $this->assertSame(0, $tester->run(['command' => 'security:install-passkeys']));
            $this->assertStringContainsString('exists', $tester->getDisplay());
            $this->assertCount(1, glob("{$base}/database/migrations/*.php") ?: []);
        } finally {
            exec(PHP_OS_FAMILY === 'Windows' ? 'rmdir /s /q ' . escapeshellarg($base) : 'rm -rf ' . escapeshellarg($base));
        }
    }

    /**
     * @param array<string, mixed> $config
     */
    private function app(array $config, ?PasskeyStoreInterface $store = null, ?ConnectionInterface $connection = null, bool $session = false, ?\Psr\SimpleCache\CacheInterface $cache = null): ApplicationInterface
    {
        $providers = [SecurityServiceProvider::class];
        if ($cache === null) {
            $providers[] = CacheServiceProvider::class;
        }
        if ($session) {
            $providers[] = SessionServiceProvider::class;
        }

        return Application::configure(sys_get_temp_dir())->withEnvironment('testing')
            ->withConfiguration(['security.secret' => str_repeat('s', 32), 'cache.default' => 'array', 'app.deployment_checks' => false, ...$config])
            ->withProviders(...$providers)
            ->withServices(static function (ServiceCollectionInterface $s) use ($store, $connection, $cache): void {
                $s->singleton(PasswordUserProviderInterface::class, static fn (): PasskeyUsers => new PasskeyUsers((new PasswordHasher(['cost' => 4], PASSWORD_BCRYPT))->hash('secret-pass')));
                if ($store !== null) {
                    $s->instance(PasskeyStoreInterface::class, $store);
                }
                if ($connection !== null) {
                    $s->instance(ConnectionInterface::class, $connection);
                }
                if ($cache !== null) {
                    $s->instance(\Psr\SimpleCache\CacheInterface::class, $cache);
                }
            })
            ->build();
    }

    /**
     * @return list<string>
     */
    private function findings(ApplicationInterface $app): array
    {
        $ids = [];
        foreach ($app->container()->tagged(ApplicationCheck::TAG) as $check) {
            assert($check instanceof ApplicationCheck);
            if ($check instanceof PasskeysCheck) {
                foreach ($check->findings($app) as $finding) {
                    $ids[] = $finding->id;
                }
            }
        }

        return $ids;
    }

    private static function cause(\Throwable $e): \Throwable
    {
        while (!$e instanceof SecurityException && $e->getPrevious() !== null) {
            $e = $e->getPrevious();
        }

        return $e;
    }
}
