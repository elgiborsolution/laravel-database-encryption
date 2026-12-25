<?php
/**
 * src/Builders/EncryptionEloquentBuilder.php.
 *
 */
namespace ESolution\DBEncryption\Builders;

use ESolution\DBEncryption\Encrypter;
use Illuminate\Database\Eloquent\Builder;
use InvalidArgumentException;

class EncryptionEloquentBuilder extends Builder
{
    private const OPERATORS = ['=', '!=', '<>', 'like', 'not like'];

    public function whereEncrypted($param1, $param2, $param3 = null)
    {
        return $this->whereRaw(...$this->encryptedWhere($param1, $param2, $param3));
    }

    public function orWhereEncrypted($param1, $param2, $param3 = null)
    {
        return $this->orWhereRaw(...$this->encryptedWhere($param1, $param2, $param3));
    }

    public function orderByEncrypted($column, $direction = 'asc')
    {
        $direction = strtolower((string) $direction);

        if (! in_array($direction, ['asc', 'desc'], true)) {
            throw new InvalidArgumentException('Order direction must be "asc" or "desc".');
        }

        return $this->orderByRaw($this->decryptSql($column).' '.$direction, [Encrypter::getKey()]);
    }

    private function encryptedWhere($column, $operator, $value): array
    {
        if ($value === null) { // two-argument form: (column, value)
            [$operator, $value] = ['=', $operator];
        }

        $operator = strtolower(trim((string) $operator));

        if (! in_array($operator, self::OPERATORS, true)) {
            throw new InvalidArgumentException("Invalid operator [{$operator}].");
        }

        return [$this->decryptSql($column)." {$operator} ?", [Encrypter::getKey(), $value]];
    }

    private function decryptSql($column): string
    {
        return Encrypter::decryptSql($this->query->getGrammar(), (string) $column);
    }
}
