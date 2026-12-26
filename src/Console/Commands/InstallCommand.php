<?php

namespace ESolution\DBEncryption\Console\Commands;

use ElgiborSolution\Support\Console\InstallsPackage;
use Illuminate\Console\Command;

class InstallCommand extends Command
{
    use InstallsPackage;

    protected $signature = 'database-encryption:install {--force : Overwrite already published files}';

    protected $description = 'Publish the database-encryption config and print the next setup steps';

    public function handle(): int
    {
        $this->publishTags(['database-encryption-config']);
        $this->nextSteps([
            'Set DB_ENCRYPTION_VERSION=2 (recommended for new apps) and DB_ENCRYPTION_INDEX_KEY (32+ bytes, different from APP_KEY)',
            'Existing v1 data: add the <column>_bidx columns, then run php artisan encryptable:migrateToV2 "App\\Models\\YourModel"',
        ]);

        return self::SUCCESS;
    }
}
