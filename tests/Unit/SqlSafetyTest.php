<?php

namespace ESolution\DBEncryption\Tests;

use ESolution\DBEncryption\Encrypter;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * AES_DECRYPT is MySQL-only, so these tests inspect the generated SQL and bindings
 * (and DB::pretend() for the validation rules) instead of executing the queries.
 */
class SqlSafetyTest extends TestCase
{
    private const PAYLOAD = "x' OR '1'='1";

    #[Test]
    public function where_encrypted_binds_the_value_and_the_key()
    {
        $query = TestUser::whereEncrypted('email', self::PAYLOAD)->orWhereEncrypted('name', 'like', '%a%');

        $this->assertStringNotContainsString(self::PAYLOAD, $query->toSql());
        $this->assertStringNotContainsString(Encrypter::getKey(), $query->toSql());
        $this->assertSame([Encrypter::getKey(), self::PAYLOAD, Encrypter::getKey(), '%a%'], $query->getBindings());
    }

    #[Test]
    public function order_by_encrypted_binds_the_key()
    {
        $query = TestUser::orderByEncrypted('name', 'DESC');

        $this->assertStringEndsWith('USING utf8mb4) desc', $query->toSql());
        $this->assertStringNotContainsString(Encrypter::getKey(), $query->toSql());
        $this->assertSame([Encrypter::getKey()], $query->getBindings());
    }

    #[Test]
    public function unique_encrypted_never_interpolates_the_input_value()
    {
        $queries = $this->pretend(['email' => 'unique_encrypted:test_users,email']);

        $this->assertCount(1, $queries);
        $this->assertStringNotContainsString(self::PAYLOAD, $queries[0]['query']);
        $this->assertStringNotContainsString(Encrypter::getKey(), $queries[0]['query']);
        $this->assertSame([Encrypter::getKey(), self::PAYLOAD], $queries[0]['bindings']);
    }

    #[Test]
    public function exists_encrypted_never_interpolates_the_input_value()
    {
        $queries = $this->pretend(['email' => 'exists_encrypted:test_users,email,status,active']);

        $this->assertCount(1, $queries);
        $this->assertStringNotContainsString(self::PAYLOAD, $queries[0]['query']);
        $this->assertStringNotContainsString(Encrypter::getKey(), $queries[0]['query']);
        $this->assertSame([Encrypter::getKey(), self::PAYLOAD, 'active'], $queries[0]['bindings']);
    }

    public static function badIdentifierRules(): array
    {
        return [
            'table' => ['unique_encrypted:test_users`;--,email'],
            'column' => ['unique_encrypted:test_users,email`)) OR 1=1 #'],
            'unique filter column' => ['unique_encrypted:test_users,email,,a b,1'],
            'exists filter column' => ['exists_encrypted:test_users,email,a=1 or 1,1'],
        ];
    }

    #[Test]
    #[DataProvider('badIdentifierRules')]
    public function rules_reject_invalid_identifiers(string $rule)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->pretend(['email' => $rule]);
    }

    public static function badBuilderCalls(): array
    {
        return [
            'column' => [fn () => TestUser::whereEncrypted('email` = 1 OR 1 #', 'x')],
            'operator' => [fn () => TestUser::whereEncrypted('email', '= 1 OR 1 = ', 'x')],
            'or operator' => [fn () => TestUser::orWhereEncrypted('email', '>', 'x')],
            'direction' => [fn () => TestUser::orderByEncrypted('name', 'asc, (select 1)')],
            'order column' => [fn () => TestUser::orderByEncrypted('name`)', 'asc')],
        ];
    }

    #[Test]
    #[DataProvider('badBuilderCalls')]
    public function builder_rejects_invalid_identifiers_operators_and_directions(\Closure $call)
    {
        $this->expectException(InvalidArgumentException::class);
        $call();
    }

    private function pretend(array $rules): array
    {
        // Listen for the raw SQL + bindings; DB::pretend() itself returns display SQL with bindings inlined.
        $queries = [];
        DB::listen(function ($event) use (&$queries) {
            $queries[] = ['query' => $event->sql, 'bindings' => $event->bindings];
        });
        DB::pretend(fn () => validator(['email' => self::PAYLOAD], $rules)->fails());

        return $queries;
    }
}
