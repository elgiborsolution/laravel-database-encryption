# elgibor-solution/laravel-database-encryption

Transparent encryption of Eloquent model attributes, with search (`whereEncrypted`) and
`unique_encrypted` / `exists_encrypted` validation rules over encrypted columns.

## Install

```bash
composer require elgibor-solution/laravel-database-encryption
php artisan database-encryption:install   # optional; writes config/database-encryption.php (= --tag=database-encryption-config)
```

- Provider `ESolution\DBEncryption\Providers\DBEncryptionServiceProvider` is auto-discovered.
- Publish tag: `database-encryption-config`. Requires `elgibor-solution/laravel-support` ^1.0 (`LegacyConfig`, `InstallsPackage`).
- No migrations ship with the package. The app's own migrations make encrypted columns `TEXT` and, for v2,
  add `<column>_bidx` (`string(64)`, nullable, unique or indexed).
- Env: `APP_KEY` (v1 key default and v2 `Crypt` key), `DB_ENCRYPTION_VERSION` (1 default, 2 recommended),
  `DB_ENCRYPTION_INDEX_KEY` (v2 only; >= 32 bytes, `base64:` accepted, must differ from `APP_KEY` / v1 key).

## Public API

| Class | Purpose |
|---|---|
| `ESolution\DBEncryption\Traits\EncryptedAttribute` | Use on a model; list attributes in `protected $encryptable = [...]`. Optional `protected $encryptionVersion = 2;` overrides config. |
| `ESolution\DBEncryption\Builders\EncryptionEloquentBuilder` | Returned by `newEloquentBuilder()` on trait models. |
| `ESolution\DBEncryption\Encrypter` | Static low-level helpers (v1 encrypt/decrypt, `blindIndex`, `identifier` allow-list). Apps rarely call it. |
| `ESolution\DBEncryption\BlindIndexGuard` | Scoped service; fails v2 lookups closed while a column has unindexed rows. |

Model / builder methods:
- `Model::whereEncrypted($column, $operatorOrValue, $value = null)`, `orWhereEncrypted(...)` — operators `=`, `!=`, `<>`, `like`, `not like` (v2: `like`/`not like` throw).
- `Model::orderByEncrypted($column, $direction = 'asc')` — v1/MySQL only; v2 throws `UnsupportedEncryptedQueryException`.
- `pluck()` / `value()` return decrypted values; `DB::table()` / `toBase()` return ciphertext.
- `$model->normalizeForBlindIndex($key, $value): string` — override for case-sensitive values (default `trim` + `mb_strtolower`).
- `$model->getEncryptionVersion(): int`, `encryptAttribute($v)`, `decryptAttribute($v)`, `blindIndex($key, $value): string`.

Validation rules (registered in `boot()`):
- `unique_encrypted:<table|ModelClass>,<column>[,<ignore_id>[,<filter_column>,<filter_value>]]`
- `exists_encrypted:<table|ModelClass>,<column>[,<filter_column>,<filter_value>[,<ignore_id>]]` or `<table>,<column>,<ignore_id>`
- Pass the model class to use its version and normalization; the table form detects v2 by the `<column>_bidx` column.

Artisan commands (all accept `--connection=`, default the model's connection):
- `encryptable:encryptModel {model}` — encrypt existing plaintext rows; skips values already ciphertext; tracks progress in an `encrypted` flag column it creates.
- `encryptable:decryptModel {model}` — reverse.
- `encryptable:migrateToV2 {model} {--chunk=200}` — adds `_bidx` columns, re-encrypts v1 rows to v2; idempotent and resumable.
- `database-encryption:install {--force}` — publishes the config (existing file kept unless `--force`), prints next steps.

Exceptions: `EncryptedQueryException` (redacted `QueryException`), `EncryptionMigrationPendingException`,
`UnsupportedEncryptedQueryException` (all in `ESolution\DBEncryption\Exceptions`). Encrypt/decrypt failures
throw Laravel's `EncryptException` / `DecryptException`.

Routes: none.

## Config

`config/database-encryption.php` (config key `database-encryption`). A leftover `laravelDatabaseEncryption` key
(2.x file or stale config cache) throws `LegacyConfigException` from `boot()` (maintenance commands only warn):

| Key | Meaning |
|---|---|
| `enable_encryption` | Global switch (read on every access). |
| `version` | Default format for models without `$encryptionVersion`: 1 legacy AES-128-ECB, 2 `Crypt` + blind index. |
| `index_key` | v2 HMAC-SHA256 blind index secret (`DB_ENCRYPTION_INDEX_KEY`). |
| `encrypt_method` | v1 cipher (`aes-128-ecb`). |
| `encrypt_key` | v1 key source (default `APP_KEY`). |

## Permissions

None. The package registers no routes.

## Events

None. No webhooks or callbacks.

## Testing in apps

No fake. Tests use the real trait: run with a real `APP_KEY` and, for v2, set
`database-encryption.index_key` to a 32+ byte value different from `APP_KEY`. v1 search helpers and
v1 validation rules need MySQL (`AES_DECRYPT`); v2 works on SQLite. Assert stored ciphertext via
`DB::table(...)` and plaintext via the model.

## Invariants (do not break)

- v1 ciphertext format and key derivation (first 16 hex chars of `sha256(encrypt_key)`) must stay readable: existing data depends on it.
- v2 blind index = `hash_hmac('sha256', "table.column\0" . normalized, index_key)`. Changing input, normalization or key invalidates every stored index.
- The key is always a bound parameter, never in SQL text; key-bearing `QueryException`s are redacted (`EncryptedQueryException::redact`).
- Table/column names only via `Encrypter::identifier()` allow-list; operators and sort direction allow-listed. No raw user input in SQL.
- v2 lookups fail closed (`EncryptionMigrationPendingException`) while unindexed rows exist; never silently miss rows.
- Encryption/decryption errors throw; never store or return a wrong value silently. Missing key throws.
- `encryptModel` never double-encrypts; the `encrypted` flag is set only when the whole row is encrypted.
- `plaintextOf()` is for trusted stored values only (would be a decryption oracle on user input).
- Index key must differ from `APP_KEY` and the v1 key (enforced).
- Never fall back to another key: the old `laravelDatabaseEncryption` key must keep failing loudly (`LegacyConfig::assertAbsent`, first line of `boot()`); a missing `encrypt_key` / `index_key` throws.

## Working on this repo

- `composer install`, `composer test` (PHPUnit + Orchestra Testbench, SQLite in-memory), `composer test-f <filter>` for one test.
  MySQL-only tests are skipped unless `DB_CONNECTION=mysql` (see `tests/TestCase.php` for env vars).
- `composer validate --strict`, `composer audit`, `composer analyse` (PHPStan level 5 + `phpstan-baseline.neon`),
  `vendor/bin/esol-lint readme README.md` (required README headings).
- CI (`.github/workflows/ci.yml`): PHP 8.3/8.4 x Laravel 12/13 on SQLite (PHPStan + README lint in the 8.4/13 cell), plus a MySQL 8 job.
- Tests in `tests/Unit`, fixtures in `tests/database`.
- CHANGELOG.md (Keep a Changelog) entry per release; SemVer; git tags without prefix (`3.0.0`); breaking changes get a section in UPGRADE.md.
