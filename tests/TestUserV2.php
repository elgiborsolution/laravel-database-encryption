<?php

namespace ESolution\DBEncryption\Tests;

use ESolution\DBEncryption\Traits\EncryptedAttribute;
use Illuminate\Database\Eloquent\Model;

class TestUserV2 extends Model
{
    use EncryptedAttribute;

    protected $table = 'test_users_v2';
    protected $fillable = ['email', 'name', 'status'];
    protected $encryptable = ['email', 'name'];
    protected $encryptionVersion = 2;
}
