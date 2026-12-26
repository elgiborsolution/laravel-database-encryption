# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [3.0.0] - 2026-12-26

### Breaking
See [UPGRADE.md](UPGRADE.md). Stored data is unchanged (same ciphertext, keys and blind indexes).
- Config file/key renamed `laravelDatabaseEncryption` → `database-encryption` (`config/database-encryption.php`).
  A leftover `laravelDatabaseEncryption` key throws `LegacyConfigException` (only maintenance commands warn)
  instead of being ignored, so a custom `encrypt_key` is never silently replaced by `APP_KEY`. Every key read
  also throws while that key is set (runtime `config([...])` writes, maintenance commands).
- Removed the deprecated `config` publish tag; use `database-encryption-config`.
- Requires PHP ^8.3 and `elgibor-solution/laravel-support` ^1.0.

### Added
- `database-encryption:install {--force}` command.
- UPGRADE.md; README sections Configuration / Permissions / Events / Testing.
- CI: PHP 8.3/8.4 x Laravel 12/13, PHPStan level 5 (with baseline), README heading lint; Dependabot; CODEOWNERS.

## [2.1.1] - 2026-12-26

### Changed
- License is Apache-2.0 everywhere: `composer.json` and the LICENSE file now agree.

## [2.1.0] - 2026-12-26

### Added
- Standard publish tag `database-encryption-config` for the config file.
- `AGENTS.md`, `CLAUDE.md` and `llms.txt` describing the package for developers and AI agents.

### Deprecated
- The generic `config` publish tag. It still works and will be removed in the next major version.

## [2.0.1] - 2026-12-26

### Fixed
- `encryptable:encryptModel` no longer double-encrypts rows that were written through Eloquent before the
  `encrypted` flag was set: values that are already this package's ciphertext are kept (v2 blind index is
  computed from the plaintext). Values assigned through the model are always encrypted as given.
- Eloquent sets the `encrypted` flag column to `1` (when the table has it) on create, and on update only when
  every encryptable value in the row is rewritten by that save, so partially updated rows are not skipped
  by `encryptModel`.
- `encryptable:encryptModel` / `encryptable:decryptModel` read, write and alter the schema on the model's
  connection; previously updates and the `encrypted` column check went to the default connection.

### Added
- `--connection` option on `encryptable:encryptModel`, `encryptable:decryptModel` and
  `encryptable:migrateToV2` (default: the model's connection).

## [2.0.0] - 2026-12-25

### Security
- `unique_encrypted` / `exists_encrypted`: the validated value is now bound instead of being
  concatenated into SQL; table and column parameters are validated against an identifier allow-list.
- `whereEncrypted` / `orWhereEncrypted` / `orderByEncrypted`: column names are validated and quoted
  by the query grammar; operators (`=`, `!=`, `<>`, `like`, `not like`) and sort direction
  (`asc`, `desc`) are allow-listed.
- The encryption key is passed to MySQL as a bound parameter instead of being written into the SQL text.
- Query exceptions that would expose the derived key (Laravel inlines bindings into the message) are
  redacted: the rules throw `EncryptedQueryException`, and the exception handler maps such
  `QueryException`s from `whereEncrypted()` etc. before reporting/rendering.
- `unique_encrypted` / `exists_encrypted` fail validation for non-scalar (array) input instead of erroring.
- Encryption and decryption failures throw `EncryptException` / `DecryptException` instead of being
  silently ignored; a missing key throws.
- README "Security notice" documents the limits of the deterministic AES-128-ECB format.

### Fixed
- The `EncryptedAttribute` trait no longer overrides the model constructor, so attributes passed to
  `new Model([...])` are filled and other traits initialize normally.
- `pluck()` on models using the trait returns decrypted values and keys (v1 and v2).
- Encrypt/decrypt commands restore the encryption switch when done.

### Changed
- Requires PHP ^8.2 and Laravel (illuminate/*) ^12.0|^13.0.
- Tests run on Orchestra Testbench with SQLite; MySQL-only search tests run when `DB_CONNECTION=mysql` (CI has a MySQL 8 job).
- GitHub Actions CI replaces Travis.

### Added
- Opt-in encryption v2 (`DB_ENCRYPTION_VERSION=2` or `protected $encryptionVersion = 2;`): values are
  stored with Laravel `Crypt` and a `<column>_bidx` HMAC-SHA256 blind index (dedicated
  `DB_ENCRYPTION_INDEX_KEY`). `whereEncrypted`, `orWhereEncrypted`, `unique_encrypted` and
  `exists_encrypted` use the index on any database. `like` and `orderByEncrypted` throw
  `UnsupportedEncryptedQueryException`. The rules accept a model class as their first parameter; the
  table-name form detects v2 from the `<column>_bidx` column.
  - The blind index HMAC is domain-separated by `table.column`. An index key equal to `APP_KEY` or the
    v1 key is refused.
  - v2 lookups fail closed with `EncryptionMigrationPendingException` while a column still has rows
    without a blind index.
- `encryptable:migrateToV2 {model} {--chunk=}`: adds blind index columns and re-encrypts v1 rows in
  chunks. It is idempotent and resumable. v2 models read not-yet-migrated v1 rows.
- MIT `LICENSE.md`.
