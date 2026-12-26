<?php
/**
 * src/Encrypter.php.
 *
 */
namespace ESolution\DBEncryption;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\EncryptException;
use Illuminate\Database\Grammar;
use InvalidArgumentException;

class Encrypter
{
    private const IDENTIFIER = '/^[A-Za-z_][A-Za-z0-9_\.]*$/';

    /**
     * @param string $value
     *
     * @return string
     */
    public static function encrypt($value)
    {
        $encrypted = openssl_encrypt((string) $value, self::method(), self::getKey(), 0, '');

        if ($encrypted === false) {
            throw new EncryptException('Could not encrypt the value.');
        }

        return $encrypted;
    }

    /**
     * @param string $value
     *
     * @return string
     */
    public static function decrypt($value)
    {
        $decrypted = openssl_decrypt((string) $value, self::method(), self::getKey(), 0, '');

        if ($decrypted === false) {
            throw new DecryptException('Could not decrypt the value.');
        }

        return $decrypted;
    }

    /**
     * SQL expression decrypting $column in MySQL. The key is a "?" placeholder:
     * bind it with getKey() so it never appears in the SQL text.
     */
    public static function decryptSql(Grammar $grammar, string $column): string
    {
        return 'CONVERT(AES_DECRYPT(FROM_BASE64('.$grammar->wrap(self::identifier($column)).'), ?) USING utf8mb4)';
    }

    /**
     * Allow-list check for table/column names coming from rule parameters or callers.
     */
    public static function identifier(string $name): string
    {
        if (! preg_match(self::IDENTIFIER, $name)) {
            throw new InvalidArgumentException("Invalid identifier [{$name}].");
        }

        return $name;
    }

    /**
     * Package setting. The deprecated key `laravelDatabaseEncryption` wins while it is set, so runtime
     * config(['laravelDatabaseEncryption.*' => ...]) after boot (e.g. a per-tenant encrypt_key) keeps working.
     * Removed with the legacy key in the next major.
     */
    public static function config(string $key, mixed $default = null): mixed
    {
        return config()->has('laravelDatabaseEncryption.'.$key)
            ? config('laravelDatabaseEncryption.'.$key)
            : config('database-encryption.'.$key, $default);
    }

    /**
     * Get the derived encryption key.
     *
     * Legacy derivation (first 16 hex chars of sha256) is kept so existing
     * ciphertext and MySQL AES_DECRYPT searches keep working.
     *
     * @return string
     */
    public static function getKey()
    {
        $key = self::config('encrypt_key');

        if ($key === null || $key === '') {
            throw new EncryptException('No encryption key configured (database-encryption.encrypt_key / APP_KEY).');
        }

        return substr(hash('sha256', $key), 0, 16);
    }

    /**
     * v2 blind index: HMAC-SHA256 over "table.column" + NUL + normalized value, keyed with the
     * dedicated index key. The table.column prefix keeps equal values in different columns unlinkable.
     */
    public static function blindIndex(string $table, string $column, string $normalized): string
    {
        return hash_hmac('sha256', $table.'.'.$column."\0".$normalized, self::indexKey());
    }

    private static function indexKey(): string
    {
        $raw = (string) self::config('index_key');
        $key = self::decodeKey($raw);

        if (strlen($key) < 32) {
            throw new EncryptException('Encryption v2 needs database-encryption.index_key (DB_ENCRYPTION_INDEX_KEY) of at least 32 bytes.');
        }

        foreach ([config('app.key'), self::config('encrypt_key')] as $other) {
            if ($other !== null && $other !== '' && ($raw === $other || $key === self::decodeKey((string) $other))) {
                throw new EncryptException('DB_ENCRYPTION_INDEX_KEY must differ from APP_KEY and the encryption key.');
            }
        }

        return $key;
    }

    private static function decodeKey(string $key): string
    {
        return str_starts_with($key, 'base64:') ? (string) base64_decode(substr($key, 7), true) : $key;
    }

    /**
     * Default blind index normalization: trimmed, lower-cased (case-insensitive equality,
     * like v1 under MySQL's default collation). Models may override normalizeForBlindIndex().
     */
    public static function normalize($value): string
    {
        return mb_strtolower(trim((string) $value));
    }

    private static function method(): string
    {
        return self::config('encrypt_method', 'aes-128-ecb');
    }
}
