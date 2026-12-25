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

     /**
     * @param $key
     * @return bool
     */
    public function isEncryptable($key)
    {
        return static::$enableEncryption
            && config('laravelDatabaseEncryption.enable_encryption', true)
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
