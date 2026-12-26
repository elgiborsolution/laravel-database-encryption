<?php

namespace ESolution\DBEncryption\Tests;

use ESolution\DBEncryption\Providers\DBEncryptionServiceProvider;
use Illuminate\Support\ServiceProvider;
use PHPUnit\Framework\Attributes\Test;

class PublishTagsTest extends TestCase
{
    #[Test]
    public function config_is_published_under_standard_and_legacy_tags()
    {
        $standard = ServiceProvider::pathsToPublish(DBEncryptionServiceProvider::class, 'database-encryption-config');

        $this->assertCount(1, $standard);
        $this->assertStringEndsWith('laravelDatabaseEncryption.php', array_values($standard)[0]);
        $this->assertSame($standard, ServiceProvider::pathsToPublish(DBEncryptionServiceProvider::class, 'config'));
    }
}
