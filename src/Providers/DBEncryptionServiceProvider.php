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
use ESolution\DBEncryption\Encrypter;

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
        $this->bootValidators();

        if ($this->app->runningInConsole()) {

            $this->publishes([
                __DIR__.'/../Config/config.php' => config_path('laravelDatabaseEncryption.php'),
            ], 'config');

            $this->commands([
                EncryptModel::class,
                DecryptModel::class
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
        $this->mergeConfigFrom(__DIR__.'/../Config/config.php', 'laravelDatabaseEncryption');
    }


    private function bootValidators()
    {
        // unique_encrypted:table,column[,ignore_id[,filter_column,filter_value]]
        Validator::extend('unique_encrypted', function ($attribute, $value, $parameters, $validator) {
            $data = $this->encryptedQuery($parameters[0], $parameters[1], $value);

            if (isset($parameters[2]) && $parameters[2] !== '') {
                $data->where('id', '!=', $parameters[2]);
            }

            if (count($parameters) > 3) {
                $data->where(Encrypter::identifier($parameters[3]), $parameters[4] ?? null);
            }

            return ! $data->exists();
        });

        // exists_encrypted:table,column[,filter_column,filter_value[,ignore_id]] or table,column,ignore_id
        Validator::extend('exists_encrypted', function ($attribute, $value, $parameters, $validator) {
            $withFilter = count($parameters) > 3;
            $ignoreId = $withFilter ? ($parameters[4] ?? '') : ($parameters[2] ?? '');

            $data = $this->encryptedQuery($parameters[0], $parameters[1], $value);

            if ($ignoreId !== '') {
                $data->where('id', '!=', $ignoreId);
            }

            if ($withFilter) {
                $data->where(Encrypter::identifier($parameters[2]), $parameters[3]);
            }

            return $data->exists();
        });
    }

    private function encryptedQuery($table, $column, $value)
    {
        $query = DB::table(Encrypter::identifier((string) $table));

        return $query->whereRaw(
            Encrypter::decryptSql($query->getGrammar(), (string) $column).' = ?',
            [Encrypter::getKey(), $value]
        );
    }
}
