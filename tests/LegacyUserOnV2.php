<?php

namespace ESolution\DBEncryption\Tests;

/**
 * The v1 `test_users` table, switched to encryption v2 (what an app does before encryptable:migrateToV2).
 */
class LegacyUserOnV2 extends TestUser
{
    protected $table = 'test_users';
    protected $encryptionVersion = 2;
}
