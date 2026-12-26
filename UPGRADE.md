# Upgrade guide

## From 2.x to 3.0

Requires elgibor-solution/laravel-support ^1.0 (installed automatically), PHP ^8.3, Laravel 12 or 13.
Stored data is unchanged: 3.0 reads and writes exactly the same ciphertext and blind indexes as 2.x
(same keys, same derivation). Env variable names are unchanged.

### Config

The config file and key are renamed. Rename your published file (keep its contents):

```diff
- config/laravelDatabaseEncryption.php
+ config/database-encryption.php
```

and every read in your code:

```diff
- config('laravelDatabaseEncryption.version')
+ config('database-encryption.version')
```

Every runtime write must use the new key too, e.g. in middleware or tenancy bootstrappers:

```diff
- config(['laravelDatabaseEncryption.encrypt_key' => $tenant->key]);
+ config(['database-encryption.encrypt_key' => $tenant->key]);
```

Then run `php artisan config:clear`, then `php artisan config:cache` (`config:cache` on top of a stale cache
throws).

As long as `config('laravelDatabaseEncryption')` is still set (old file, or a config cache built before the
upgrade), the app throws `ElgiborSolution\Support\Exceptions\LegacyConfigException` on HTTP requests,
queue workers, `encryptable:*` commands, `migrate`, `route:cache` and `config:cache`. It is never ignored:
ignoring it would silently replace a custom `encrypt_key` with the `APP_KEY` default and write data you
cannot read with your real key. Only maintenance commands (`package:discover`, `vendor:publish`,
`config:clear`, `cache:clear`, `optimize:clear`, `route:clear`, `about`, `list`, `help`,
`database-encryption:install`) warn at boot, so you can fix the app. Independently of boot, every key read
(encrypt, decrypt, `whereEncrypted`, blind index) throws `LegacyConfigException` while
`config('laravelDatabaseEncryption')` is set, including after a runtime `config([...])` write and inside
maintenance commands.

### Publish tag

```diff
- php artisan vendor:publish --tag=config
+ php artisan vendor:publish --tag=database-encryption-config
+ # or: php artisan database-encryption:install
```

### Commands

New `database-encryption:install {--force}`: publishes the config (keeps an existing file unless `--force`)
and prints the next steps.

## From 1.x to 2.0

Existing models stay on v1 unless you opt in. Moving to v2 is optional and described in
"Migrating existing v1 data to v2".

* Requires PHP 8.2+ and Laravel 12 or 13.
* Stored data is unchanged: 2.0 reads and writes the same ciphertext as 1.x. No data migration needed.
* Encryption/decryption failures now throw (`Illuminate\Contracts\Encryption\EncryptException` /
  `DecryptException`) instead of silently storing or returning a wrong value. Reading a plaintext
  value from an `$encryptable` column now throws: run `php artisan encryptable:encryptModel` on
  legacy tables first.
* A missing `encrypt_key` (defaults to `APP_KEY`) now throws instead of encrypting with an empty key.
* The trait no longer defines a constructor, so `new Model([...])`, `fill()` and other traits'
  initializers work. `config('laravelDatabaseEncryption.enable_encryption')` is read on each access.
* `whereEncrypted`/`orWhereEncrypted` only accept `=`, `!=`, `<>`, `like`, `not like`;
  `orderByEncrypted` only `asc`/`desc`; column/table names must be plain identifiers
  (`table.column` is allowed and is now quoted as two identifiers).
