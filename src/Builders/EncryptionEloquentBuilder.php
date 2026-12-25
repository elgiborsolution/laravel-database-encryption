<?php
/**
 * src/Builders/EncryptionEloquentBuilder.php.
 *
 */
namespace ESolution\DBEncryption\Builders;

use ESolution\DBEncryption\BlindIndexGuard;
use ESolution\DBEncryption\Encrypter;
use ESolution\DBEncryption\Exceptions\UnsupportedEncryptedQueryException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Expression;
use Illuminate\Support\Str;
use InvalidArgumentException;

class EncryptionEloquentBuilder extends Builder
{
    private const OPERATORS = ['=', '!=', '<>', 'like', 'not like'];

    public function whereEncrypted($param1, $param2, $param3 = null)
    {
        $where = $this->encryptedWhere($param1, $param2, $param3);

        return $this->usesBlindIndex() ? $this->where(...$where) : $this->whereRaw(...$where);
    }

    public function orWhereEncrypted($param1, $param2, $param3 = null)
    {
        $where = $this->encryptedWhere($param1, $param2, $param3);

        return $this->usesBlindIndex() ? $this->orWhere(...$where) : $this->orWhereRaw(...$where);
    }

    public function orderByEncrypted($column, $direction = 'asc')
    {
        $direction = strtolower((string) $direction);

        if (! in_array($direction, ['asc', 'desc'], true)) {
            throw new InvalidArgumentException('Order direction must be "asc" or "desc".');
        }

        if ($this->usesBlindIndex()) {
            throw new UnsupportedEncryptedQueryException('orderByEncrypted() is not supported for encryption v2 attributes.');
        }

        return $this->orderByRaw($this->decryptSql($column).' '.$direction, [Encrypter::getKey()]);
    }

    /**
     * Eloquent's pluck() reads raw column values, bypassing getAttribute(): decrypt them (and keys) here.
     * value() already goes through the model. Aliased columns ("email as e") are returned as stored.
     */
    public function pluck($column, $key = null)
    {
        $results = parent::pluck($column, $key);

        if (! method_exists($this->model, 'isEncryptable')) {
            return $results;
        }

        $valueColumn = $this->unqualified($column);
        $keyColumn = $key === null ? null : $this->unqualified($key);

        if (! $this->model->isEncryptable($valueColumn) && ($keyColumn === null || ! $this->model->isEncryptable($keyColumn))) {
            return $results;
        }

        $decrypt = fn ($value, $column) => $column !== null && $this->model->isEncryptable($column) && ! is_null($value) && $value != ''
            ? $this->model->decryptAttribute($value)
            : $value;

        return $results->mapWithKeys(fn ($value, $k) => [$decrypt($k, $keyColumn) => $decrypt($value, $valueColumn)]);
    }

    private function unqualified($column): string
    {
        $column = $column instanceof Expression ? $column->getValue($this->getGrammar()) : (string) $column;

        return Str::after($column, $this->model->getTable().'.');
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

        if (! $this->usesBlindIndex()) {
            return [$this->decryptSql($column)." {$operator} ?", [Encrypter::getKey(), $value]];
        }

        if (str_contains($operator, 'like')) {
            throw new UnsupportedEncryptedQueryException('LIKE / partial search is not supported for encryption v2 attributes (blind index supports =, !=, <> only).');
        }

        $column = Encrypter::identifier((string) $column);
        app(BlindIndexGuard::class)->assertReady($this->model->getConnection(), $this->model->getTable(), $column);

        // Like SQL (and v1), != / <> does not match rows where the attribute is NULL.
        return [$column.'_bidx', $operator, $this->model->blindIndex($column, $value)];
    }

    private function usesBlindIndex(): bool
    {
        return method_exists($this->model, 'getEncryptionVersion') && $this->model->getEncryptionVersion() >= 2;
    }

    private function decryptSql($column): string
    {
        return Encrypter::decryptSql($this->query->getGrammar(), (string) $column);
    }
}
