<?php

declare(strict_types=1);

namespace Zana\Security\Passkey;

use Zana\Database\Migration\Migration;
use Zana\Database\Schema\Blueprint;
use Zana\Database\Schema\Schema;

/**
 * The passkeys table of DatabasePasskeyStore (FE-87). `security:install-passkeys` writes a migration that returns it.
 */
final class PasskeysMigration extends Migration
{
    public function __construct(private readonly string $table = DatabasePasskeyStore::TABLE)
    {
    }

    public function up(Schema $schema): void
    {
        $table = $this->table;
        $schema->create($table, static function (Blueprint $t) use ($table): void {
            $t->string('id_hash', 64)->primary();
            $t->text('credential_id');
            $t->string('user_id', 190);
            $t->string('user_handle', 100);
            $t->text('public_key');
            $t->bigInteger('sign_count');
            $t->boolean('backup_eligible');
            $t->boolean('backed_up');
            $t->string('transports', 100);
            $t->string('aaguid', 32);
            $t->string('name', 100);
            $t->bigInteger('created_at');
            $t->bigInteger('last_used_at')->nullable();
            $t->index(['user_id'], "{$table}_user_index");
        });
    }

    public function down(Schema $schema): void
    {
        $schema->dropIfExists($this->table);
    }
}
