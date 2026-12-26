<?php

namespace ESolution\DBEncryption\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Database\Schema\Blueprint;

/**
 * Re-encrypts a model's encryptable columns from v1 (AES-128-ECB) to v2 (Laravel Crypt) and fills
 * the `<column>_bidx` blind index columns. Only rows with a missing blind index are touched, so the
 * command is idempotent and can be re-run to resume after an interruption.
 */
class MigrateModelToV2 extends Command
{
    protected $signature = 'encryptable:migrateToV2 {model} {--chunk=200} {--connection= : Database connection (default: the model\'s connection)}';

    protected $description = 'Migrate a model\'s encrypted columns to encryption v2 (Crypt + blind index)';

    public function handle(): int
    {
        $class = $this->argument('model');

        if (! class_exists($class) || ! method_exists($class, 'getEncryptionVersion')) {
            $this->error("{$class} is not a model using the EncryptedAttribute trait.");

            return self::FAILURE;
        }

        $model = new $class();
        if ($connection = $this->option('connection')) {
            $model->setConnection($connection);
        }

        if ($model->getEncryptionVersion() < 2) {
            $this->error("Set `protected \$encryptionVersion = 2;` on {$class} first.");

            return self::FAILURE;
        }

        $table = $model->getTable();
        $key = $model->getKeyName();
        $attributes = $model->getEncryptableAttributes();
        $connection = $model->getConnection();
        $schema = $connection->getSchemaBuilder();

        $missing = array_values(array_filter($attributes, fn ($a) => ! $schema->hasColumn($table, $a.'_bidx')));
        if ($missing) {
            $this->comment('Adding blind index columns: '.implode(', ', $missing));
            $schema->table($table, function (Blueprint $t) use ($missing) {
                foreach ($missing as $attribute) {
                    $t->string($attribute.'_bidx', 64)->nullable()->index();
                }
            });
        }

        $pending = fn () => $connection->table($table)->where(function ($q) use ($attributes) {
            foreach ($attributes as $a) {
                $q->orWhere(fn ($q) => $q->whereNull($a.'_bidx')->whereNotNull($a)->where($a, '!=', ''));
            }
        });

        $this->comment($pending()->count().' records to migrate');

        $pending()->chunkById((int) $this->option('chunk'), function ($rows) use ($model, $attributes, $connection, $table, $key) {
            foreach ($rows as $row) {
                $update = [];
                foreach ($attributes as $a) {
                    if ($row->{$a} === null || $row->{$a} === '') {
                        continue;
                    }
                    // decryptAttribute() reads v2 or falls back to v1 and throws if neither: no data is overwritten blindly.
                    $update += $model->encryptedColumns($a, $model->decryptAttribute($row->{$a}));
                }
                $connection->table($table)->where($key, $row->{$key})->update($update);
            }
        }, $key);

        $this->comment('Finished migration to encryption v2');

        return self::SUCCESS;
    }
}
