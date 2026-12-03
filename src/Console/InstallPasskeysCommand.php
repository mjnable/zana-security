<?php

declare(strict_types=1);

namespace Zana\Security\Console;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Style\SymfonyStyle;
use Zana\Console\Command;
use Zana\Core\ApplicationInterface;
use Zana\Core\ConsoleScript;
use Zana\Security\Passkey\PasskeysMigration;

/**
 * security:install-passkeys (2.41, FE-87): writes database/migrations/<date>_create_passkeys_table.php, a migration
 * that returns PasskeysMigration, the table of DatabasePasskeyStore. Run migrate afterwards.
 */
#[AsCommand(name: 'security:install-passkeys', description: 'Write the migration of the passkeys table')]
final class InstallPasskeysCommand extends Command
{
    private const string STUB = <<<'PHP'
        <?php

        declare(strict_types=1);

        // The passkeys table of mj-zana/security (security.passkeys.store "database").
        return new \Zana\Security\Passkey\PasskeysMigration();

        PHP;

    public function handle(ApplicationInterface $application, SymfonyStyle $io): int
    {
        $folder = $application->path('database', 'migrations');
        foreach (glob("{$folder}/*_create_passkeys_table.php") ?: [] as $existing) {
            $io->writeln('The passkeys migration exists: ' . basename($existing) . '.');

            return self::SUCCESS;
        }
        if (!is_dir($folder) && !mkdir($folder, 0777, true) && !is_dir($folder)) {
            $io->error("Cannot create {$folder}.");

            return self::FAILURE;
        }

        $file = $folder . '/' . gmdate('Y_m_d_His') . '_create_passkeys_table.php';
        file_put_contents($file, self::STUB);
        $io->success('Wrote ' . basename($file) . ' (' . PasskeysMigration::class . '). Run ' . ConsoleScript::command('migrate') . '.');

        return self::SUCCESS;
    }
}
