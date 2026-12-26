<?php
/**
 * src/Encrypter.php.
 *
 */
namespace ESolution\DBEncryption;

use ElgiborSolution\Support\Exceptions\LegacyConfigException;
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
     * Get the derived encryption key.
     *
     * Legacy derivation (first 16 hex chars of sha256) is kept so existing
     * ciphertext and MySQL AES_DECRYPT searches keep working.
     *
     * @return string
     */
    public static function getKey()
    {
        self::refuseLegacyConfig();
        $key = config('database-encryption.encrypt_key');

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
        self::refuseLegacyConfig();
        $raw = (string) config('database-encryption.index_key');
        $key = self::decodeKey($raw);

        if (strlen($key) < 32) {
            throw new EncryptException('Encryption v2 needs database-encryption.index_key (DB_ENCRYPTION_INDEX_KEY) of at least 32 bytes.');
        }

        foreach ([config('app.key'), config('database-encryption.encrypt_key')] as $other) {
            if ($other !== null && $other !== '' && ($raw === $other || $key === self::decodeKey((string) $other))) {
                throw new EncryptException('DB_ENCRYPTION_INDEX_KEY must differ from APP_KEY and the encryption key.');
            }
        }

        return $key;
    }

    /**
     * Checked on every key read, not only at boot: a runtime write to the 2.x key (tenant middleware) or a
     * maintenance command (boot only warns there) must never encrypt with the APP_KEY default.
     */
    private static function refuseLegacyConfig(): void
    {
        if (config('laravelDatabaseEncryption') !== null) {
            throw new LegacyConfigException('elgibor-solution/laravel-database-encryption: config laravelDatabaseEncryption is set; move it to database-encryption (config file, config cache and runtime config([...]) writes; see UPGRADE.md). Refusing to encrypt with another key.');
        }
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
        return config('database-encryption.encrypt_method', 'aes-128-ecb');
    }
}
