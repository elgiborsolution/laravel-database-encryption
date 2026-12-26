<?php

namespace ESolution\DBEncryption\Tests;

use ElgiborSolution\Support\Exceptions\LegacyConfigException;
use ESolution\DBEncryption\Encrypter;
use ESolution\DBEncryption\Providers\DBEncryptionServiceProvider;
use Illuminate\Contracts\Encryption\EncryptException;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\Test;

/** 3.0: config key laravelDatabaseEncryption -> database-encryption, with no silent fallback to APP_KEY. */
class UpgradeTest extends TestCase
{
    /** A 2.x published config/laravelDatabaseEncryption.php with a custom key (not APP_KEY). */
    private const OLD_FILE = [
        'enable_encryption' => true,
        'version' => 1,
        'index_key' => null,
        'encrypt_method' => 'aes-128-ecb',
        'encrypt_key' => 'golden-2x-key',
    ];

    private function bootProviderAgain(bool $console, string $command = 'package:discover'): void
    {
        $property = new \ReflectionProperty($this->app, 'isRunningInConsole');
        $before = [$property->getValue($this->app), $_SERVER['argv'] ?? null];
        $property->setValue($this->app, $console);
        $_SERVER['argv'] = ['artisan', $command];
        try {
            (new DBEncryptionServiceProvider($this->app))->boot();
        } finally {
            $property->setValue($this->app, $before[0]);
            $_SERVER['argv'] = $before[1];
        }
    }

    #[Test]
    public function config_lives_under_the_new_key(): void
    {
        $this->assertSame('aes-128-ecb', config('database-encryption.encrypt_method'));
        $this->assertSame(config('app.key'), config('database-encryption.encrypt_key'));
        $this->assertNull(config('laravelDatabaseEncryption'));
    }

    #[Test]
    public function an_old_published_config_fails_loudly_instead_of_encrypting_with_app_key(): void
    {
        // Without the check, the package default (APP_KEY) would silently replace the app's custom key.
        config(['laravelDatabaseEncryption' => self::OLD_FILE]);

        foreach ([false, 'route:cache', 'config:cache', 'queue:work', 'encryptable:encryptModel', 'encryptable:migrateToV2', 'migrate'] as $command) {
            try {
                $command === false ? $this->bootProviderAgain(console: false) : $this->bootProviderAgain(console: true, command: $command);
                $this->fail('expected LegacyConfigException in '.($command ?: 'HTTP'));
            } catch (LegacyConfigException $e) {
                $this->assertStringContainsString('rename config/laravelDatabaseEncryption.php to config/database-encryption.php', $e->getMessage());
            }
        }
    }

    #[Test]
    public function an_untouched_old_published_config_also_fails(): void
    {
        config(['laravelDatabaseEncryption' => ['encrypt_key' => config('app.key')] + self::OLD_FILE]);

        $this->expectException(LegacyConfigException::class);
        $this->bootProviderAgain(console: false);
    }

    #[Test]
    public function maintenance_commands_only_warn(): void
    {
        config(['laravelDatabaseEncryption' => self::OLD_FILE]);

        Log::spy();
        foreach (['package:discover', 'config:clear', 'database-encryption:install'] as $command) {
            $this->bootProviderAgain(console: true, command: $command);
        }
        Log::shouldHaveReceived('warning')->times(3);
    }

    /** Every key read refuses the old key, so runtime writes (2.x tenant middleware) never encrypt with APP_KEY. */
    private function assertEveryKeyReadThrows(): void
    {
        foreach ([
            fn () => Encrypter::encrypt('foo@bar.com'),
            fn () => Encrypter::decrypt('9izrRdXMEWoCcxpQfxXFKg=='),
            fn () => Encrypter::getKey(),
            fn () => Encrypter::blindIndex('test_users_v2', 'email', 'jane@example.com'),
        ] as $i => $read) {
            try {
                $read();
                $this->fail("key read #{$i} did not throw");
            } catch (LegacyConfigException $e) {
                $this->assertStringContainsString('laravelDatabaseEncryption', $e->getMessage());
            }
        }
    }

    #[Test]
    public function a_runtime_write_to_the_old_key_after_boot_throws_on_every_key_read(): void
    {
        config(['laravelDatabaseEncryption.encrypt_key' => 'golden-2x-key']);

        $this->assertEveryKeyReadThrows();
    }

    #[Test]
    public function maintenance_commands_warn_at_boot_but_still_refuse_to_encrypt(): void
    {
        config(['laravelDatabaseEncryption' => self::OLD_FILE]);
        Log::spy();

        foreach (['package:discover', 'database-encryption:install'] as $command) {
            $property = new \ReflectionProperty($this->app, 'isRunningInConsole');
            $before = [$property->getValue($this->app), $_SERVER['argv'] ?? null];
            $property->setValue($this->app, true);
            $_SERVER['argv'] = ['artisan', $command];
            try {
                (new DBEncryptionServiceProvider($this->app))->boot();
                $this->assertEveryKeyReadThrows();
            } finally {
                $property->setValue($this->app, $before[0]);
                $_SERVER['argv'] = $before[1];
            }
        }
        Log::shouldHaveReceived('warning')->times(2);
    }

    #[Test]
    public function only_this_packages_install_command_warns(): void
    {
        config(['laravelDatabaseEncryption' => self::OLD_FILE]);
        Log::spy();
        $this->bootProviderAgain(console: true, command: 'database-encryption:install');
        Log::shouldHaveReceived('warning')->once();

        foreach (['other:install', 'route:cache'] as $command) {
            try {
                $this->bootProviderAgain(console: true, command: $command);
                $this->fail("expected LegacyConfigException in {$command}");
            } catch (LegacyConfigException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    #[Test]
    public function a_missing_key_never_falls_back_to_app_key(): void
    {
        // e.g. a config cache built before the upgrade: the new key is absent.
        config(['database-encryption' => null]);

        try {
            Encrypter::encrypt('foo@bar.com');
            $this->fail('expected EncryptException');
        } catch (EncryptException $e) {
            $this->assertStringContainsString('database-encryption.encrypt_key', $e->getMessage());
        }

        $this->expectException(EncryptException::class);
        Encrypter::blindIndex('test_users_v2', 'email', 'jane@example.com');
    }

    #[Test]
    public function data_written_by_2x_reads_back_identically_under_the_new_key(): void
    {
        // Recorded with 2.1.1 (config laravelDatabaseEncryption.encrypt_key = 'golden-2x-key', phpunit.xml index key).
        config(['database-encryption.encrypt_key' => 'golden-2x-key']);

        $this->assertSame('foo@bar.com', Encrypter::decrypt('9izrRdXMEWoCcxpQfxXFKg=='));
        $this->assertSame('9izrRdXMEWoCcxpQfxXFKg==', Encrypter::encrypt('foo@bar.com'));
        $this->assertSame('9827d84f317719ee55460290beaa2c985896c4a769bf9ad8b5742f022b078228', Encrypter::blindIndex('test_users_v2', 'email', 'jane@example.com'));
    }

    #[Test]
    public function install_is_idempotent_and_force_overwrites(): void
    {
        $target = config_path('database-encryption.php');
        File::delete($target);

        try {
            $this->artisan('database-encryption:install')
                ->expectsOutputToContain('DB_ENCRYPTION_INDEX_KEY')
                ->expectsOutputToContain('encryptable:migrateToV2')
                ->assertSuccessful();
            $this->assertFileExists($target);

            file_put_contents($target, "<?php return ['edited' => true];\n");
            $this->artisan('database-encryption:install')->assertSuccessful();
            $this->assertStringContainsString('edited', (string) file_get_contents($target));

            $this->artisan('database-encryption:install', ['--force' => true])->assertSuccessful();
            $this->assertStringNotContainsString('edited', (string) file_get_contents($target));
        } finally {
            File::delete($target);
        }
    }
}
