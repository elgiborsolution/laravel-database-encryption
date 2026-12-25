<?php

namespace ESolution\DBEncryption\Tests;

use ESolution\DBEncryption\Encrypter;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\EncryptException;
use Illuminate\Support\Facades\DB;
use Illuminate\Foundation\Testing\RefreshDatabase;
use PHPUnit\Framework\Attributes\Test;

class EncryptedTest extends TestCase
{

    use RefreshDatabase;

    #[Test]
    public function it_test_if_encryption_decoding_is_working()
    {
        $name = 'Jhon';
        $email = 'foo@bar.com';

        $user = $this->createUser($name, $email);

        $this->assertEquals($user->email, $email);
        $this->assertEquals($user->name, $name);
    }

    #[Test]
    public function it_test_if_encryption_encoding_is_working()
    {
        $name = 'Jhon';
        $email = 'foo@bar.com';
        $user = $this->createUser($name, $email);

        $userRaw = DB::table('test_users')->select('*')->first();

        $this->assertEquals($userRaw->email, $user->encryptAttribute($email));
        $this->assertEquals($userRaw->name, $user->encryptAttribute($name));
    }


    #[Test]
    public function it_test_that_encrypt_model_commands_encrypt_existing_records()
    {
        TestUser::$enableEncryption = false;

        $user = $this->createUser();

        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class]);
        $raw = DB::table('test_users')->select('*')->first();

        $this->assertEquals($raw->email, $user->encryptAttribute($user->email));
        $this->assertEquals($raw->name, $user->encryptAttribute($user->name));

        TestUser::$enableEncryption = true;
    }


    #[Test]
    public function it_test_that_where_in_query_builder_is_working()
    {
        $this->requiresMysql();
        $email = 'example@email.com';
        $this->createUser('Jhon Doe', $email);

        $user = TestUser::whereEncrypted('email', '=', $email)->first();

        $this->assertNotNull($user);
    }

    #[Test]
    public function it_assert_that_where_does_not_retrieve_a_user_with_incorrect_email()
    {
        $this->requiresMysql();
        $this->createUser();

        $user = TestUser::whereEncrypted('email', '=', 'non_existing@email.com')->first();

        $this->assertNull($user);
    }


    #[Test]
    public function it_test_that_validation_rule_exists_when_record_exists_is_working()
    {
        $this->requiresMysql();
        $email = 'example@email.com';

        $this->createUser('Jhon Doe', $email);

        $validator = validator(compact('email'), ['email' => 'exists_encrypted:test_users,email']);

        $this->assertFalse($validator->fails());
    }

    #[Test]
    public function it_test_that_validation_rule_exists_when_record_does_not_exists_is_working()
    {
        $this->requiresMysql();
        $this->createUser();

        $validator = validator(
            ['email' => 'non_existing@email.com'],
            ['email' => 'exists_encrypted:test_users,email']
        );

        $this->assertTrue($validator->fails());
    }


    #[Test]
    public function it_test_that_validation_rule_unique_when_record_exists_is_working()
    {
        $this->requiresMysql();
        $email = 'example@email.com';

        $this->createUser('Jhon Doe', $email);

        $validator = validator(compact('email'), ['email' => 'unique_encrypted:test_users,email']);

        $this->assertTrue($validator->fails());
    }

    #[Test]
    public function it_test_that_validation_rule_unique_when_record_does_not_exists_is_working()
    {
        $this->requiresMysql();
        $this->createUser();

        $validator = validator(
            ['email' => 'non_existing@email.com'],
            ['email' => 'unique_encrypted:test_users,email']
        );

        $this->assertFalse($validator->fails());
    }

    #[Test]
    public function it_tests_that_empty_values_are_not_encrypted()
    {
        $user = $this->createUser(null, 'example@email.com');
        $raw = DB::table('test_users')->select('*')->first();

        $this->assertEmpty($raw->name);
        $this->assertEmpty($user->name);
    }


    #[Test]
    public function it_test_that_decrypt_command_is_working()
    {
        TestUser::$enableEncryption = false;

        $user = $this->createUser();

        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class]);
        $this->artisan('encryptable:decryptModel', ['model' => TestUser::class]);
        $raw = DB::table('test_users')->select('*')->first();


        $this->assertEquals($user->email, $raw->email);
        $this->assertEquals($user->name, $raw->name);

        TestUser::$enableEncryption = true;
    }

    #[Test]
    public function it_test_that_where_query_is_working_with_non_lowercase_values()
    {
        $this->requiresMysql();
        $this->createUser();
        $this->assertNotNull(TestUser::whereEncrypted('email', '=', 'JhOn@DoE.cOm')->first());
    }

    #[Test]
    public function it_test_that_whereencrypted_can_handle_single_quote()
    {
        $this->requiresMysql();
        $email = "JhOn@DoE.cOm'";
        $name = "Single's";
        $this->createUser($name, $email);
        $query = TestUser::whereEncrypted('email', $email)->orWhereEncrypted('name', $name)->first();

        $this->assertNotNull($query);
    }

    #[Test]
    public function it_fills_attributes_passed_to_the_constructor()
    {
        $user = new TestUser(['name' => 'Jane', 'email' => 'jane@doe.com']);

        $this->assertSame('Jane', $user->name);
        $this->assertSame(Encrypter::encrypt('jane@doe.com'), $user->getAttributes()['email']);
    }

    #[Test]
    public function it_throws_instead_of_returning_garbage_when_decryption_fails()
    {
        DB::table('test_users')->insert(['name' => 'not-ciphertext', 'email' => 'x', 'password' => 'x']);

        $this->expectException(DecryptException::class);
        TestUser::first()->name;
    }

    #[Test]
    public function it_throws_instead_of_storing_plaintext_when_no_key_is_configured()
    {
        config(['laravelDatabaseEncryption.encrypt_key' => null]);

        $this->expectException(EncryptException::class);
        new TestUser(['name' => 'secret']);
    }

    #[Test]
    public function it_still_decrypts_ciphertext_written_by_previous_versions()
    {
        // aes-128-ecb, key = substr(sha256(APP_KEY), 0, 16): the v1 on-disk format.
        $legacy = openssl_encrypt('foo@bar.com', 'aes-128-ecb', substr(hash('sha256', config('laravelDatabaseEncryption.encrypt_key')), 0, 16), 0, '');

        $this->assertSame('foo@bar.com', Encrypter::decrypt($legacy));
    }

    #[Test]
    public function pluck_and_value_return_decrypted_values()
    {
        $this->createUser('Jhon', 'jhon@doe.com');
        $this->createUser('Ann', 'ann@doe.com');

        $this->assertSame(['jhon@doe.com', 'ann@doe.com'], TestUser::query()->orderBy('id')->pluck('email')->all());
        $this->assertSame(['jhon@doe.com', 'ann@doe.com'], TestUser::query()->orderBy('id')->pluck((new TestUser)->getTable().'.email')->all());
        $this->assertSame(['jhon@doe.com' => 'Jhon', 'ann@doe.com' => 'Ann'], TestUser::query()->orderBy('id')->pluck('name', 'email')->all());
        $this->assertSame([1 => 'Jhon', 2 => 'Ann'], TestUser::query()->orderBy('id')->pluck('name', 'id')->all());
        $this->assertSame('jhon@doe.com', TestUser::query()->orderBy('id')->value('email'));
        $this->assertSame(['1', '2'], array_map('strval', TestUser::query()->orderBy('id')->pluck('id')->all()));
    }
}
