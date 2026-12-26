<?php
/**
 * src/Providers/EncryptServiceProvider.php.
 *
 */
namespace ESolution\DBEncryption\Providers;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\ServiceProvider;

use ESolution\DBEncryption\Console\Commands\EncryptModel;
use ESolution\DBEncryption\Console\Commands\DecryptModel;
use ESolution\DBEncryption\Console\Commands\MigrateModelToV2;
use ESolution\DBEncryption\Console\Commands\InstallCommand;
use ElgiborSolution\Support\Config\LegacyConfig;
use ESolution\DBEncryption\BlindIndexGuard;
use ESolution\DBEncryption\Encrypter;
use ESolution\DBEncryption\Exceptions\EncryptedQueryException;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\QueryException;

class DBEncryptionServiceProvider extends ServiceProvider
{
    /**
     * Bootstrap the application services.
     *
     * This method is called after all other service providers have
     * been registered, meaning you have access to all other services
     * that have been registered by the framework.
     *
     * @return void
     */
    public function boot()
    {
        // 3.0 renamed the config key. An old file must fail loudly: ignoring it would silently
        // switch a custom encrypt_key to the APP_KEY default (unreadable / mixed-key data).
        LegacyConfig::assertAbsent('elgibor-solution/laravel-database-encryption', 'laravelDatabaseEncryption', [
            '' => 'rename config/laravelDatabaseEncryption.php to config/database-encryption.php',
        ]);

        $this->bootValidators();

        // Failing queries from whereEncrypted() etc. run outside this package; their
        // QueryException message inlines bindings (the key). Redact before reporting/rendering.
        $this->callAfterResolving(ExceptionHandler::class, function ($handler) {
            if (method_exists($handler, 'map')) {
                $handler->map(fn (QueryException $e) => EncryptedQueryException::redact($e));
            }
        });

        if ($this->app->runningInConsole()) {

            $this->publishes([
                __DIR__.'/../Config/config.php' => config_path('database-encryption.php'),
            ], 'database-encryption-config');

            $this->commands([
                EncryptModel::class,
                DecryptModel::class,
                MigrateModelToV2::class,
                InstallCommand::class,
            ]);
        }
    }

    /**
     * Register the application services.
     *
     * @return void
     */
    public function register()
    {
        // Only this package's install command (and the generic maintenance commands) may boot with the old key.
        LegacyConfig::installCommand('laravelDatabaseEncryption', 'database-encryption:install');
        $this->mergeConfigFrom(__DIR__.'/../Config/config.php', 'database-encryption');
        $this->app->scoped(BlindIndexGuard::class);
    }


    private function bootValidators()
    {
        // The first parameter may also be a model class using EncryptedAttribute (needed to pick up
        // a per-model $encryptionVersion / normalizeForBlindIndex()); a plain table uses the config version.
        // unique_encrypted:table,column[,ignore_id[,filter_column,filter_value]]
        Validator::extend('unique_encrypted', function ($attribute, $value, $parameters, $validator) {
            if (! is_scalar($value)) {
                return false;
            }

            $data = $this->encryptedQuery($parameters[0], $parameters[1], $value);

            if (isset($parameters[2]) && $parameters[2] !== '') {
                $data->where('id', '!=', $parameters[2]);
            }

            if (count($parameters) > 3) {
                $data->where(Encrypter::identifier($parameters[3]), $parameters[4] ?? null);
            }

            return ! $this->runExists($data);
        });

        // exists_encrypted:table,column[,filter_column,filter_value[,ignore_id]] or table,column,ignore_id
        Validator::extend('exists_encrypted', function ($attribute, $value, $parameters, $validator) {
            if (! is_scalar($value)) {
                return false;
            }

            $withFilter = count($parameters) > 3;
            $ignoreId = $withFilter ? ($parameters[4] ?? '') : ($parameters[2] ?? '');

            $data = $this->encryptedQuery($parameters[0], $parameters[1], $value);

            if ($ignoreId !== '') {
                $data->where('id', '!=', $ignoreId);
            }

            if ($withFilter) {
                $data->where(Encrypter::identifier($parameters[2]), $parameters[3]);
            }

            return $this->runExists($data);
        });
    }

    private function runExists($query): bool
    {
        try {
            return $query->exists();
        } catch (QueryException $e) {
            throw EncryptedQueryException::redact($e);
        }
    }

    private function encryptedQuery($table, $column, $value)
    {
        $table = (string) $table;
        $model = str_contains($table, '\\') && class_exists($table) && method_exists($table, 'getEncryptionVersion')
            ? new $table
            : null;

        $connection = $model ? $model->getConnection() : DB::connection();
        $table = $model ? $model->getTable() : Encrypter::identifier($table);
        $column = Encrypter::identifier((string) $column);
        $query = $connection->table($table);
        $guard = $this->app->make(BlindIndexGuard::class);

        // Table form: a `<column>_bidx` column means v2. Use the model-class form for a custom normalizeForBlindIndex().
        $v2 = $model ? $model->getEncryptionVersion() >= 2 : $guard->hasBlindIndex($connection, $table, $column);

        if ($v2) {
            $guard->assertReady($connection, $table, $column);

            return $query->where($column.'_bidx', $model
                ? $model->blindIndex($column, $value)
                : Encrypter::blindIndex($table, $column, Encrypter::normalize($value)));
        }

        return $query->whereRaw(
            Encrypter::decryptSql($query->getGrammar(), (string) $column).' = ?',
            [Encrypter::getKey(), $value]
        );
    }
}
