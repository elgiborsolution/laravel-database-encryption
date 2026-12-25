<?php
/**
 * src/Traits/EncryptedAttribute.php.
 *
 */
namespace ESolution\DBEncryption\Traits;

use ESolution\DBEncryption\Builders\EncryptionEloquentBuilder;
use ESolution\DBEncryption\Encrypter;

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
        $value = Encrypter::decrypt($value);
      }
      return $value;
    }

    public function setAttribute($key, $value)
    {
      if ($this->isEncryptable($key) && (!is_null($value) && $value != ''))
      {
        $value = Encrypter::encrypt($value);
      }
      return parent::setAttribute($key, $value);
    }

    public function attributesToArray()
    {
        $attributes = parent::attributesToArray();
        if ($attributes) {
          foreach ($attributes as $key => $value)
          {
            if ($this->isEncryptable($key) && (!is_null($value)) && $value != '')
            {
              $attributes[$key] = Encrypter::decrypt($value);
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
       return (!is_null($value) && $value != '') ? Encrypter::decrypt($value) : $value;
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
        return (!is_null($value) && $value != '') ? Encrypter::encrypt($value) : $value;
    }
}
