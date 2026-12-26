<?php

namespace ESolution\DBEncryption\Tests;

use ESolution\DBEncryption\Encrypter;
use PHPUnit\Framework\Attributes\Test;

class ConfigKeyTest extends TestCase
{
    protected function getEnvironmentSetUp($app)
    {
        parent::getEnvironmentSetUp($app);

        if ($this->name() === 'legacy_published_config_overrides_the_new_key') {
            // What an app with a published config/database-encryption.php has before providers boot.
            $app['config']->set('laravelDatabaseEncryption', ['version' => 2, 'encrypt_key' => 'legacy-key']);
        }
    }

    #[Test]
    public function package_defaults_are_under_the_new_key()
    {
        $this->assertTrue(config('database-encryption.enable_encryption'));
        $this->assertSame(1, config('database-encryption.version'));
        $this->assertSame('aes-128-ecb', config('database-encryption.encrypt_method'));
    }

    #[Test]
    public function legacy_published_config_overrides_the_new_key()
    {
        $this->assertSame(2, config('database-encryption.version'));
        $this->assertSame('legacy-key', config('database-encryption.encrypt_key'));
        $this->assertSame('aes-128-ecb', config('database-encryption.encrypt_method'));
        $this->assertSame(substr(hash('sha256', 'legacy-key'), 0, 16), Encrypter::getKey());
    }

    #[Test]
    public function runtime_override_of_the_legacy_key_after_boot_is_honoured()
    {
        // e.g. a per-tenant key set by app code after the provider booted
        config(['laravelDatabaseEncryption.encrypt_key' => 'tenant-key']);

        $this->assertSame(substr(hash('sha256', 'tenant-key'), 0, 16), Encrypter::getKey());
        $this->assertSame('tenant-key', Encrypter::config('encrypt_key'));
    }

    #[Test]
    public function runtime_override_of_the_new_key_is_honoured()
    {
        config(['database-encryption.encrypt_key' => 'new-key']);

        $this->assertSame(substr(hash('sha256', 'new-key'), 0, 16), Encrypter::getKey());
    }
}
