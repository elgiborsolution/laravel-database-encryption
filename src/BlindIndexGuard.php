<?php

namespace ESolution\DBEncryption;

use ESolution\DBEncryption\Exceptions\EncryptionMigrationPendingException;
use Illuminate\Database\ConnectionInterface;

/**
 * Bound as a scoped singleton: results are cached for one request / job only.
 */
class BlindIndexGuard
{
    private array $ready = [];

    private array $hasIndex = [];

    /**
     * @throws EncryptionMigrationPendingException when a non-empty value has no blind index yet
     */
    public function assertReady(ConnectionInterface $connection, string $table, string $column): void
    {
        $id = $connection->getName().'|'.$table.'|'.$column;

        if (isset($this->ready[$id])) {
            return;
        }

        $pending = ! $this->hasBlindIndex($connection, $table, $column) || $connection->table($table)
            ->whereNull($column.'_bidx')
            ->whereNotNull($column)
            ->where($column, '!=', '')
            ->exists();

        if ($pending) {
            throw new EncryptionMigrationPendingException(
                "Encrypted column [{$table}.{$column}] has no [{$column}_bidx] column or rows without a blind index; v2 lookups would miss them. "
                .'Run `php artisan encryptable:migrateToV2 <Model>` to finish the migration.'
            );
        }

        $this->ready[$id] = true;
    }

    public function hasBlindIndex(ConnectionInterface $connection, string $table, string $column): bool
    {
        $id = $connection->getName().'|'.$table.'|'.$column;

        return $this->hasIndex[$id] ??= $connection->getSchemaBuilder()->hasColumn($table, $column.'_bidx');
    }
}
