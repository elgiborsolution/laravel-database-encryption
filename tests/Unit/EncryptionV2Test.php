<?php

namespace ESolution\DBEncryption\Tests;

use ESolution\DBEncryption\Encrypter;
use ESolution\DBEncryption\Exceptions\EncryptionMigrationPendingException;
use ESolution\DBEncryption\Exceptions\UnsupportedEncryptedQueryException;
use Illuminate\Contracts\Encryption\EncryptException;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

class EncryptionV2Test extends TestCase
{
    private function makeUser(string $email = 'Jane@Example.com', ?string $name = 'Jane'): TestUserV2
    {
        return TestUserV2::create(['email' => $email, 'name' => $name]);
    }

    #[Test]
    public function it_stores_authenticated_ciphertext_and_a_blind_index()
    {
        $user = $this->makeUser();
        $raw = DB::table('test_users_v2')->first();

        $this->assertSame('Jane@Example.com', Crypt::decryptString($raw->email));
        $this->assertNotSame($raw->email, $user->encryptAttribute('Jane@Example.com')); // random IV
        $this->assertSame(hash_hmac('sha256', "test_users_v2.email\0jane@example.com", base64_decode(substr(config('laravelDatabaseEncryption.index_key'), 7))), $raw->email_bidx);
        $this->assertSame('Jane@Example.com', $user->fresh()->email);
        $this->assertArrayNotHasKey('email_bidx', $user->fresh()->toArray());
        $this->assertSame('Jane@Example.com', $user->fresh()->toArray()['email']);
    }

    #[Test]
    public function null_values_store_no_ciphertext_and_no_index()
    {
        $this->makeUser('a@b.c', null);
        $raw = DB::table('test_users_v2')->first();

        $this->assertNull($raw->name);
        $this->assertNull($raw->name_bidx);
    }

    #[Test]
    public function where_encrypted_uses_the_blind_index_on_any_database()
    {
        $this->makeUser();
        $this->makeUser('other@example.com', 'Other');

        $this->assertSame('Jane', TestUserV2::whereEncrypted('email', ' JANE@example.com')->first()->name);
        $this->assertNull(TestUserV2::whereEncrypted('email', 'nobody@example.com')->first());
        $this->assertSame(['Other'], TestUserV2::whereEncrypted('email', '!=', 'jane@example.com')->get()->pluck('name')->all());
        $this->assertSame(2, TestUserV2::whereEncrypted('name', 'jane')->orWhereEncrypted('name', 'other')->count());

        $query = TestUserV2::whereEncrypted('email', 'jane@example.com');
        $this->assertStringNotContainsString('AES_DECRYPT', $query->toSql());
        $this->assertStringNotContainsString('jane@example.com', implode(',', $query->getBindings()));
    }

    #[Test]
    public function like_and_order_by_are_rejected_in_v2()
    {
        foreach ([
            fn () => TestUserV2::whereEncrypted('email', 'like', '%jane%'),
            fn () => TestUserV2::orWhereEncrypted('email', 'not like', '%jane%'),
            fn () => TestUserV2::orderByEncrypted('email'),
        ] as $call) {
            try {
                $call();
                $this->fail('Expected UnsupportedEncryptedQueryException');
            } catch (UnsupportedEncryptedQueryException $e) {
                $this->assertStringContainsString('v2', $e->getMessage());
            }
        }
    }

    #[Test]
    public function validation_rules_use_the_blind_index_with_a_model_class()
    {
        $user = $this->makeUser();
        $rule = fn ($r) => ['email' => $r];

        $this->assertTrue(validator(['email' => 'jane@example.com'], $rule('unique_encrypted:'.TestUserV2::class.',email'))->fails());
        $this->assertFalse(validator(['email' => 'new@example.com'], $rule('unique_encrypted:'.TestUserV2::class.',email'))->fails());
        $this->assertFalse(validator(['email' => 'jane@example.com'], $rule('unique_encrypted:'.TestUserV2::class.",email,{$user->id}"))->fails());
        $this->assertFalse(validator(['email' => 'JANE@example.com'], $rule('exists_encrypted:'.TestUserV2::class.',email'))->fails());
        $this->assertTrue(validator(['email' => 'jane@example.com'], $rule('exists_encrypted:'.TestUserV2::class.',email,status,blocked'))->fails());
        $this->assertTrue(validator(['email' => 'nobody@example.com'], $rule('exists_encrypted:'.TestUserV2::class.',email'))->fails());
    }

    #[Test]
    public function table_form_rules_detect_v2_from_the_bidx_column_regardless_of_config_version()
    {
        $this->makeUser();
        config(['laravelDatabaseEncryption.version' => 1]);

        $this->assertTrue(validator(['email' => 'jane@example.com'], ['email' => 'unique_encrypted:test_users_v2,email'])->fails());
        $this->assertFalse(validator(['email' => 'jane@example.com'], ['email' => 'exists_encrypted:test_users_v2,email'])->fails());
    }

    #[Test]
    public function v2_lookups_fail_closed_while_rows_are_not_migrated()
    {
        $this->createUser('Jhon', 'jhon@doe.com'); // v1 row, no blind index column yet

        $lookups = [
            'builder' => fn () => LegacyUserOnV2::whereEncrypted('email', 'jhon@doe.com')->first(),
            'unique (model)' => fn () => validator(['email' => 'jhon@doe.com'], ['email' => 'unique_encrypted:'.LegacyUserOnV2::class.',email'])->fails(),
            'exists (model)' => fn () => validator(['email' => 'jhon@doe.com'], ['email' => 'exists_encrypted:'.LegacyUserOnV2::class.',email'])->fails(),
        ];
        $this->assertAllThrowPending($lookups);

        // Columns exist but the row has no index yet (e.g. interrupted migration): still fail closed,
        // including the table-name rule form, which now detects v2 from the bidx column.
        Schema::table('test_users', function ($t) {
            $t->string('email_bidx', 64)->nullable();
            $t->string('name_bidx', 64)->nullable();
        });
        $this->app->forgetScopedInstances();
        $lookups['unique (table)'] = fn () => validator(['email' => 'jhon@doe.com'], ['email' => 'unique_encrypted:test_users,email'])->fails();
        $this->assertAllThrowPending($lookups);
    }

    private function assertAllThrowPending(array $lookups): void
    {
        foreach ($lookups as $name => $lookup) {
            try {
                $lookup();
                $this->fail("{$name}: expected EncryptionMigrationPendingException");
            } catch (EncryptionMigrationPendingException $e) {
                $this->assertStringContainsString('encryptable:migrateToV2', $e->getMessage());
            }
        }
    }

    #[Test]
    public function blind_index_is_domain_separated_per_table_and_column()
    {
        $user = $this->makeUser('same', 'same');
        $raw = DB::table('test_users_v2')->first();

        $this->assertNotSame($raw->email_bidx, $raw->name_bidx);
        $this->assertNotSame($user->blindIndex('email', 'same'), (new LegacyUserOnV2)->blindIndex('email', 'same'));
    }

    #[Test]
    public function index_key_equal_to_app_key_is_refused()
    {
        config(['laravelDatabaseEncryption.index_key' => config('app.key')]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('must differ');
        $this->makeUser();
    }

    #[Test]
    public function a_missing_or_short_index_key_throws()
    {
        config(['laravelDatabaseEncryption.index_key' => 'too-short']);

        $this->expectException(EncryptException::class);
        $this->makeUser();
    }

    #[Test]
    public function v1_rows_stay_readable_after_switching_a_model_to_v2()
    {
        $this->createUser('Jhon', 'jhon@doe.com'); // written as v1

        $this->assertSame('jhon@doe.com', LegacyUserOnV2::first()->email);
    }

    #[Test]
    public function migrate_command_re_encrypts_v1_rows_idempotently_and_resumably()
    {
        $this->createUser('Jhon', 'jhon@doe.com');
        $this->createUser(null, 'second@doe.com');

        $this->artisan('encryptable:migrateToV2', ['model' => LegacyUserOnV2::class, '--chunk' => 1])->assertSuccessful();

        $this->assertTrue(Schema::hasColumns('test_users', ['email_bidx', 'name_bidx']));
        $rows = DB::table('test_users')->orderBy('id')->get();
        $this->assertSame('jhon@doe.com', Crypt::decryptString($rows[0]->email));
        $this->assertSame('Jhon', Crypt::decryptString($rows[0]->name));
        $this->assertNull($rows[1]->name);
        $this->assertNull($rows[1]->name_bidx);
        $this->assertSame('Jhon', LegacyUserOnV2::whereEncrypted('email', 'JHON@doe.com')->first()->name);

        // Re-run: nothing pending, ciphertext untouched.
        $this->artisan('encryptable:migrateToV2', ['model' => LegacyUserOnV2::class])
            ->expectsOutput('0 records to migrate')->assertSuccessful();
        $this->assertEquals($rows, DB::table('test_users')->orderBy('id')->get());

        // Resume: a row left half-done (no index yet) is picked up; already-v2 ciphertext is accepted.
        DB::table('test_users')->where('id', $rows[1]->id)->update(['email_bidx' => null]);
        $this->artisan('encryptable:migrateToV2', ['model' => LegacyUserOnV2::class])
            ->expectsOutput('1 records to migrate')->assertSuccessful();
        $this->assertSame('second@doe.com', LegacyUserOnV2::whereEncrypted('email', 'second@doe.com')->first()->email);
        $this->assertEquals($rows[0], DB::table('test_users')->where('id', $rows[0]->id)->first());
    }

    #[Test]
    public function migrate_command_refuses_models_not_on_v2()
    {
        $this->artisan('encryptable:migrateToV2', ['model' => TestUser::class])->assertFailed();
        $this->assertFalse(Schema::hasColumn('test_users', 'email_bidx'));
    }

    #[Test]
    public function migrate_command_stops_on_undecryptable_data_without_overwriting_it()
    {
        DB::table('test_users')->insert(['name' => 'plaintext', 'email' => 'x', 'password' => 'x']);

        try {
            $this->artisan('encryptable:migrateToV2', ['model' => LegacyUserOnV2::class])->run();
            $this->fail('Expected a DecryptException');
        } catch (\Illuminate\Contracts\Encryption\DecryptException) {
        }

        $this->assertSame('plaintext', DB::table('test_users')->value('name'));
    }

    #[Test]
    public function pluck_and_value_return_decrypted_values()
    {
        $this->makeUser('jhon@doe.com', 'Jhon');
        $this->makeUser('ann@doe.com', 'Ann');

        $this->assertSame(['jhon@doe.com', 'ann@doe.com'], TestUserV2::query()->orderBy('id')->pluck('email')->all());
        $this->assertSame(['jhon@doe.com', 'ann@doe.com'], TestUserV2::query()->orderBy('id')->pluck((new TestUserV2)->getTable().'.email')->all());
        $this->assertSame(['jhon@doe.com' => 'Jhon', 'ann@doe.com' => 'Ann'], TestUserV2::query()->orderBy('id')->pluck('name', 'email')->all());
        $this->assertSame([1 => 'Jhon', 2 => 'Ann'], TestUserV2::query()->orderBy('id')->pluck('name', 'id')->all());
        $this->assertSame('jhon@doe.com', TestUserV2::query()->orderBy('id')->value('email'));
        $this->assertSame(['1', '2'], array_map('strval', TestUserV2::query()->orderBy('id')->pluck('id')->all()));
    }
}
