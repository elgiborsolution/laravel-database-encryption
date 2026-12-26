<?php

namespace ESolution\DBEncryption\Tests;

use ESolution\DBEncryption\Encrypter;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

class IdempotentEncryptionTest extends TestCase
{
    protected function getEnvironmentSetUp($app)
    {
        parent::getEnvironmentSetUp($app);
        $app['config']->set('database.connections.secondary', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    }

    private function addEncryptedFlag(string $table, ?string $connection = null): void
    {
        Schema::connection($connection)->table($table, fn (Blueprint $t) => $t->tinyInteger('encrypted')->default(0));
    }

    #[Test]
    public function re_saving_a_loaded_model_keeps_the_plaintext()
    {
        $user = $this->createUser('Jhon', 'jhon@doe.com');

        $loaded = TestUser::find($user->id);
        $loaded->password = 'changed';
        $loaded->save();
        $loaded->save();

        $this->assertSame(Encrypter::encrypt('jhon@doe.com'), DB::table('test_users')->value('email'));
        $this->assertSame('jhon@doe.com', $loaded->fresh()->email);
        $this->assertSame('Jhon', $loaded->fresh()->name);
    }

    #[Test]
    public function assigned_input_that_looks_like_ciphertext_is_encrypted_like_any_plaintext()
    {
        $v1Cipher = Encrypter::encrypt('secret@victim.com');
        $user = $this->createUser('Jhon', 'jhon@doe.com');
        $user->fill(['email' => $v1Cipher])->save();
        $this->assertSame($v1Cipher, $user->fresh()->email);

        $v2Cipher = (new TestUserV2())->encryptAttribute('secret@victim.com');
        $v2 = TestUserV2::create(['email' => 'a@b.c']);
        $v2->setAttribute('email', $v2Cipher);
        $v2->save();
        $this->assertSame($v2Cipher, $v2->fresh()->email);
    }

    #[Test]
    public function updating_an_unrelated_column_does_not_flag_a_plaintext_row()
    {
        $this->addEncryptedFlag('test_users');
        DB::table('test_users')->insert(['name' => 'Jhon', 'email' => 'jhon@doe.com', 'password' => 'x', 'encrypted' => 0]);

        $user = TestUser::first();
        $user->password = 'y';
        $user->save();
        $this->assertSame(0, (int) DB::table('test_users')->value('encrypted'));

        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class])->assertSuccessful();

        $this->assertSame(Encrypter::encrypt('jhon@doe.com'), DB::table('test_users')->value('email'));
        $this->assertSame(Encrypter::encrypt('Jhon'), DB::table('test_users')->value('name'));
        $this->assertSame('jhon@doe.com', $user->fresh()->email);
    }

    #[Test]
    public function updating_every_encrypted_value_flags_the_row()
    {
        $this->addEncryptedFlag('test_users');
        DB::table('test_users')->insert(['name' => 'Jhon', 'email' => 'jhon@doe.com', 'password' => 'x', 'encrypted' => 0]);

        $user = TestUser::first();
        $user->email = 'new@doe.com';
        $user->save();
        $this->assertSame(0, (int) DB::table('test_users')->value('encrypted')); // name still plaintext

        $user->name = 'Jhon';
        $user->email = 'newer@doe.com'; // unchanged ciphertext is not dirty, so it would not count as written
        $user->save();
        $this->assertSame(1, (int) DB::table('test_users')->value('encrypted'));
    }

    #[Test]
    public function saving_through_eloquent_sets_the_encrypted_flag()
    {
        $this->addEncryptedFlag('test_users');

        $this->createUser('Jhon', 'jhon@doe.com');

        $this->assertSame(1, (int) DB::table('test_users')->value('encrypted'));
    }

    #[Test]
    public function encrypt_command_after_eloquent_save_does_not_double_encrypt_and_decrypt_command_restores_plaintext()
    {
        $this->addEncryptedFlag('test_users');
        $user = $this->createUser('Jhon', 'jhon@doe.com');
        DB::table('test_users')->update(['encrypted' => 0]); // rows written before the flag was maintained

        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class])->assertSuccessful();
        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class])->assertSuccessful();

        $this->assertSame(Encrypter::encrypt('jhon@doe.com'), DB::table('test_users')->value('email'));
        $this->assertSame('jhon@doe.com', $user->fresh()->email);
        $this->assertSame('Jhon', $user->fresh()->name);

        $this->artisan('encryptable:decryptModel', ['model' => TestUser::class])->assertSuccessful();
        $this->assertSame('jhon@doe.com', DB::table('test_users')->value('email'));
    }

    #[Test]
    public function plaintext_that_is_not_ciphertext_is_still_encrypted()
    {
        $user = $this->createUser('Jhon', 'QUJDREVGR0hJSktMTU5PUA=='); // valid base64, 16 bytes, not our ciphertext

        $this->assertSame(Encrypter::encrypt('QUJDREVGR0hJSktMTU5PUA=='), DB::table('test_users')->value('email'));
        $this->assertSame('QUJDREVGR0hJSktMTU5PUA==', $user->fresh()->email);
    }

    #[Test]
    public function commands_default_to_the_models_connection()
    {
        Schema::connection('secondary')->create('test_users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name')->nullable();
            $t->string('email');
            $t->string('password');
            $t->timestamps();
        });
        DB::connection('secondary')->table('test_users')->insert(['name' => 'Jhon', 'email' => 'jhon@doe.com', 'password' => 'x']);

        $this->artisan('encryptable:encryptModel', ['model' => SecondaryTestUser::class])->assertSuccessful();

        $this->assertSame(Encrypter::encrypt('jhon@doe.com'), DB::connection('secondary')->table('test_users')->value('email'));
        $this->assertFalse(Schema::hasColumn('test_users', 'encrypted')); // default connection untouched

        $this->artisan('encryptable:decryptModel', ['model' => SecondaryTestUser::class])->assertSuccessful();
        $this->assertSame('jhon@doe.com', DB::connection('secondary')->table('test_users')->value('email'));
    }

    #[Test]
    public function connection_option_overrides_the_models_connection()
    {
        $this->addEncryptedFlag('test_users');
        Schema::connection('secondary')->create('test_users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name')->nullable();
            $t->string('email');
            $t->string('password');
            $t->tinyInteger('encrypted')->default(0);
            $t->timestamps();
        });
        DB::connection('secondary')->table('test_users')->insert(['name' => 'Jhon', 'email' => 'jhon@doe.com', 'password' => 'x']);
        DB::table('test_users')->insert(['name' => 'Main', 'email' => 'main@doe.com', 'password' => 'x']);

        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class, '--connection' => 'secondary'])->assertSuccessful();

        $this->assertSame(Encrypter::encrypt('jhon@doe.com'), DB::connection('secondary')->table('test_users')->value('email'));
        $this->assertSame('main@doe.com', DB::table('test_users')->value('email'));

        $this->artisan('encryptable:decryptModel', ['model' => TestUser::class, '--connection' => 'secondary'])->assertSuccessful();
        $this->assertSame('jhon@doe.com', DB::connection('secondary')->table('test_users')->value('email'));
    }

    #[Test]
    public function migrate_to_v2_accepts_a_connection_option()
    {
        Schema::connection('secondary')->create('test_users_v2', function (Blueprint $t) {
            $t->increments('id');
            $t->text('name')->nullable();
            $t->text('email');
            $t->timestamps();
        });
        DB::connection('secondary')->table('test_users_v2')->insert(['name' => Encrypter::encrypt('Jane'), 'email' => Encrypter::encrypt('jane@example.com')]);

        $this->artisan('encryptable:migrateToV2', ['model' => TestUserV2::class, '--connection' => 'secondary'])->assertSuccessful();

        $this->assertSame('jane@example.com', Crypt::decryptString(DB::connection('secondary')->table('test_users_v2')->value('email')));
        $this->assertNull(DB::table('test_users_v2')->value('email')); // default connection untouched
    }
}

class SecondaryTestUser extends TestUser
{
    protected $connection = 'secondary';
    protected $table = 'test_users';
}
