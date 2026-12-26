<?php

namespace ESolution\DBEncryption\Tests;

use ElgiborSolution\Support\SupportServiceProvider;
use ESolution\DBEncryption\Providers\DBEncryptionServiceProvider;

class TestCase extends \Orchestra\Testbench\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->loadMigrationsFrom(__DIR__ . '/database/migrations');
    }

    protected function getPackageProviders($app)
    {
        return [
            SupportServiceProvider::class,
            DBEncryptionServiceProvider::class,
        ];
    }

    protected function getEnvironmentSetUp($app)
    {
        // Default: Testbench's in-memory SQLite. Set DB_CONNECTION=mysql to run the
        // AES_DECRYPT search tests against a real MySQL server.
        if (getenv('DB_CONNECTION') === 'mysql') {
            $app['config']->set('database.default', 'mysql');
            $app['config']->set('database.connections.mysql', [
                'driver' => 'mysql',
                'host' => getenv('DB_HOST') ?: '127.0.0.1',
                'port' => getenv('DB_PORT') ?: '3306',
                'database' => getenv('DB_DATABASE') ?: 'test',
                'username' => getenv('DB_USERNAME') ?: 'root',
                'password' => getenv('DB_PASSWORD') ?: '',
            ]);
        }
    }

    protected function requiresMysql(): void
    {
        if ($this->app['db']->connection()->getDriverName() !== 'mysql') {
            $this->markTestSkipped('Requires MySQL (AES_DECRYPT). Set DB_CONNECTION=mysql.');
        }
    }

    public function createUser($name = 'Jhon Doe', $email = 'jhon@doe.com'): TestUser
    {
        return TestUser::factory()->create(['name' => $name, 'email' => $email, 'password' => 'abcdef']);
    }
}
