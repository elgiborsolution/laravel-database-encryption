<?php
/**
 * src/Traits/EncryptedAttribute.php.
 *
 */
namespace ESolution\DBEncryption\Traits;

use ESolution\DBEncryption\Builders\EncryptionEloquentBuilder;
use ESolution\DBEncryption\Encrypter;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Facades\Crypt;

trait EncryptedAttribute {

    /**
     * Runtime switch (used by the encrypt/decrypt commands). Encryption is active
     * only when this AND config('laravelDatabaseEncryption.enable_encryption') are true.
     */
    public static $enableEncryption = true;

    /** @var \WeakMap<\Illuminate\Database\Connection, array<string, bool>> table => has an `encrypted` flag column */
    protected static $encryptedFlagColumns;

    public static function bootEncryptedAttribute(): void
    {
        // Keep the commands' `encrypted` flag in sync, but only when this save leaves the whole row encrypted:
        // flagging a partially written row would make encryptModel skip its remaining plaintext columns.
        static::creating(function ($model) {
            if ($model->encryptionActive() && $model->hasEncryptedFlagColumn()) {
                $model->attributes['encrypted'] = 1;
            }
        });
        static::updating(function ($model) {
            if ($model->encryptionActive() && $model->writesEveryEncryptedValue() && $model->hasEncryptedFlagColumn()) {
                $model->attributes['encrypted'] = 1;
            }
        });
    }

    /**
     * True when every encryptable attribute holding a value is (re)written encrypted by this save.
     */
    protected function writesEveryEncryptedValue(): bool
    {
        foreach ($this->getEncryptableAttributes() as $key) {
            if (! array_key_exists($key, $this->attributes)) {
                return false; // not loaded: unknown state
            }
            $value = $this->attributes[$key];
            if (! is_null($value) && $value !== '' && ! $this->isDirty($key)) {
                return false;
            }
        }

        return true;
    }

    public function encryptionActive(): bool
    {
        return static::$enableEncryption && config('laravelDatabaseEncryption.enable_encryption', true);
    }

    protected function hasEncryptedFlagColumn(): bool
    {
        $connection = $this->getConnection();
        $cache = static::$encryptedFlagColumns ??= new \WeakMap();
        $tables = $cache[$connection] ?? [];

        if (! isset($tables[$this->getTable()])) {
            $tables[$this->getTable()] = $connection->getSchemaBuilder()->hasColumn($this->getTable(), 'encrypted');
            $cache[$connection] = $tables;
        }

        return $tables[$this->getTable()];
    }

     /**
     * @param $key
     * @return bool
     */
    public function isEncryptable($key)
    {
        return $this->encryptionActive()
            && in_array($key, $this->getEncryptableAttributes(), true);
    }

    /**
     * @return mixed
     */
    public function getEncryptableAttributes()
    {
        return $this->encryptable ?? [];
    }

    public function getAttribute($key)
    {
      $value = parent::getAttribute($key);
      if ($this->isEncryptable($key) && (!is_null($value) && $value != ''))
      {
        $value = $this->decryptAttribute($value);
      }
      return $value;
    }

    public function setAttribute($key, $value)
    {
      if (! $this->isEncryptable($key)) {
        return parent::setAttribute($key, $value);
      }

      foreach ($this->encryptedColumns($key, $value) as $column => $stored) {
        parent::setAttribute($column, $stored);
      }

      return $this;
    }

    public function attributesToArray()
    {
        $attributes = parent::attributesToArray();
        if ($attributes) {
          foreach ($attributes as $key => $value)
          {
            if ($this->isEncryptable($key) && (!is_null($value)) && $value != '')
            {
              $attributes[$key] = $this->decryptAttribute($value);
            }
            if ($this->isEncryptable($key) && $this->getEncryptionVersion() >= 2) {
              unset($attributes[$key.'_bidx']);
            }
          }
        }
        return $attributes;
    }

    // Extend EncryptionEloquentBuilder
    public function newEloquentBuilder($query)
    {
        return new EncryptionEloquentBuilder($query);
    }

    /**
     * Decrypt Attribute
     *
     * @param string $value
     *
     * @return string
     */
    public function decryptAttribute($value)
    {
        if (is_null($value) || $value == '') {
            return $value;
        }

        if ($this->getEncryptionVersion() < 2) {
            return Encrypter::decrypt($value);
        }

        try {
            return Crypt::decryptString($value);
        } catch (DecryptException $e) {
            // Not yet migrated (encryptable:migrateToV2): read the v1 format; throws if that fails too.
            return Encrypter::decrypt($value);
        }
    }

    /**
     * Encrypt Attribute
     *
     * @param string $value
     *
     * @return string
     */
    public function encryptAttribute($value)
    {
        if (is_null($value) || $value == '') {
            return $value;
        }

        return $this->getEncryptionVersion() < 2 ? Encrypter::encrypt($value) : Crypt::encryptString((string) $value);
    }

    /**
     * 1 = legacy AES-128-ECB (MySQL-searchable), 2 = Laravel Crypt + blind index.
     */
    public function getEncryptionVersion(): int
    {
        return (int) (property_exists($this, 'encryptionVersion')
            ? $this->encryptionVersion
            : config('laravelDatabaseEncryption.version', 1));
    }

    /**
     * Columns to store for an encryptable attribute: the ciphertext, plus `<key>_bidx` in v2.
     */
    public function encryptedColumns($key, $value): array
    {
        $columns = [$key => $this->encryptAttribute($value)];

        if ($this->getEncryptionVersion() >= 2) {
            $columns[$key.'_bidx'] = (is_null($value) || $value == '') ? null : $this->blindIndex($key, $value);
        }

        return $columns;
    }

    /**
     * The plaintext of $value if it is already ciphertext this model can decrypt, otherwise $value itself.
     * v1 (unauthenticated ECB) only counts as ciphertext when it decrypts to valid UTF-8.
     * For trusted stored values only (encryptModel): never apply to user input, that would be a decryption oracle.
     */
    public function plaintextOf($value)
    {
        if (! is_string($value) || $value === '') {
            return $value;
        }

        try {
            $plain = $this->decryptAttribute($value);
        } catch (DecryptException $e) {
            return $value;
        }

        return mb_check_encoding($plain, 'UTF-8') ? $plain : $value;
    }

    public function blindIndex($key, $value): string
    {
        return Encrypter::blindIndex($this->getTable(), $key, $this->normalizeForBlindIndex($key, $value));
    }

    /**
     * Override for case-sensitive attributes (e.g. tokens): return (string) $value.
     */
    public function normalizeForBlindIndex($key, $value): string
    {
        return Encrypter::normalize($value);
    }
}
