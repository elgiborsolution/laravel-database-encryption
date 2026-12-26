# Laravel Database Encryption Package


[![Latest Version on Packagist](https://img.shields.io/packagist/v/elgibor-solution/laravel-database-encryption.svg?style=flat-square)](https://packagist.org/packages/elgibor-solution/laravel-database-encryption) 
[![MIT Licensed](https://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat-square)](LICENSE.md) 
[![CI](https://github.com/elgiborsolution/laravel-database-encryption/actions/workflows/ci.yml/badge.svg)](https://github.com/elgiborsolution/laravel-database-encryption/actions/workflows/ci.yml) 
[![Total Downloads](https://img.shields.io/packagist/dt/elgibor-solution/laravel-database-encryption.svg?style=flat-square)](https://packagist.org/packages/elgibor-solution/laravel-database-encryption)


## Package for encrypting and decrypting model attributes for Laravel using openssl

## Key Features

* Encrypt, Decrypt database fields easily
* Minimal configuration
* Include searching encrypted data using the following:
    `whereEncrypted` and `orWhereEncrypted`
* uses openssl for encrypting and decrypting fields

## Requirements

* Laravel: 12.x or 13.x (use 1.x for older Laravel versions)
* PHP: >= 8.2
* Encryption v2 (recommended): any database Laravel supports.
* Encryption v1 (legacy): MySQL 5.7+/8.x (or MariaDB with `FROM_BASE64`/`AES_DECRYPT`) for `whereEncrypted`,
  `orWhereEncrypted`, `orderByEncrypted`, `unique_encrypted` and `exists_encrypted`.

## Encryption versions

| | v2 (recommended) | v1 (legacy, default for compatibility) |
|---|---|---|
| Ciphertext | Laravel `Crypt` with `APP_KEY` (AES-256-CBC + MAC, random IV) | AES-128-ECB, no IV, no MAC |
| Search | `<column>_bidx` HMAC-SHA256 blind index: `=`, `!=`, `<>` | MySQL `AES_DECRYPT` in SQL: `=`, `!=`, `<>`, `like`, `not like`, `orderByEncrypted` |
| Databases | any | MySQL / MariaDB |

**New projects should use v2.** v1 stays the default only so existing installs keep working
unchanged; see the security notice below.

### Enabling v2

1. Generate a dedicated blind index key and set the default version. The package refuses an index
   key equal to `APP_KEY` or the v1 key:

   ```bash
   php -r "echo 'DB_ENCRYPTION_INDEX_KEY=base64:'.base64_encode(random_bytes(32)).PHP_EOL;" >> .env
   echo "DB_ENCRYPTION_VERSION=2" >> .env
   ```

   Or opt in per model with `protected $encryptionVersion = 2;` (overrides the config default).

2. Each encrypted attribute needs a `TEXT` column plus a `<attribute>_bidx` column:

   ```php
   $table->text('email');
   $table->string('email_bidx', 64)->nullable()->unique(); // ->index() if not unique
   ```

3. Query and validate as before. `like` / `not like` and `orderByEncrypted()` throw
   `ESolution\DBEncryption\Exceptions\UnsupportedEncryptedQueryException` in v2. Ordering and partial
   matching on ciphertext are not possible.

   ```php
   User::whereEncrypted('email', $request->email)->first();
   // Recommended: pass the model class so its version and normalization are used.
   'email' => 'unique_encrypted:'.User::class.',email,'.$user->id,
   ```

   With the table-name form (`unique_encrypted:users,email`), v2 is detected from the presence of
   the `email_bidx` column, using the default normalization.

   As in SQL (and v1), `!=` / `<>` never match rows where the attribute is `NULL`.

Blind index values are normalized with `trim()` + `mb_strtolower()`, so equality is
case-insensitive. Override `normalizeForBlindIndex($key, $value)` on the model for case-sensitive
values such as tokens. The HMAC input is prefixed with `table.column`, so equal values in different
columns get different indexes. Renaming the table or column therefore requires re-indexing:
clear the `_bidx` values and run `encryptable:migrateToV2`. A blind index still reveals which rows
share a value within a column. Use it only on columns
you need to look up. Rotating `DB_ENCRYPTION_INDEX_KEY` invalidates every index; rotating `APP_KEY`
works through Laravel's `APP_PREVIOUS_KEYS`.

### Migrating existing v1 data to v2

Running the migration is a **required deploy step**. Until every non-empty value of a column has a
blind index, v2 lookups on it (`whereEncrypted`, `unique_encrypted`, `exists_encrypted`) **fail
closed** with `ESolution\DBEncryption\Exceptions\EncryptionMigrationPendingException`. They never
silently miss unmigrated rows, which would mean failed logins or duplicate "unique" values. Reading
attributes keeps working the whole time.

1. Put the app in maintenance mode (or accept lookup errors for the duration), then deploy with
   `protected $encryptionVersion = 2;` on the model. v2 models still read v1 rows, and new writes are v2.
2. Run the migration, then bring the app back up. It adds missing `_bidx` columns, then re-encrypts
   and indexes rows in chunks.
   It is idempotent: only rows without a blind index are touched, so re-run it to resume after an
   interruption. It stops on a value that decrypts under neither format, without overwriting it.

   ```bash
   php artisan encryptable:migrateToV2 "App\Models\User" --chunk=500
   ```

   Make sure the encrypted columns are `TEXT` first: v2 ciphertext is longer than v1.

Plaintext tables can be encrypted straight to v2 with `encryptable:encryptModel` once the model is on v2.

## Security notice (v1)

Read this before using v1.

* **Deterministic encryption.** Values are encrypted with AES-128-ECB and no IV so that MySQL
  can decrypt them in SQL for searching. The same plaintext always produces the same ciphertext,
  so anyone with read access to the table can see which rows share a value (and ECB leaks
  repeated 16-byte blocks). There is no integrity check (no MAC): ciphertext can be tampered with
  undetected.
* **Weak key derivation.** The AES key is the first 16 hex characters of `sha256(encrypt_key)`
  (64 bits of key material). It is kept only so existing data stays readable.
* **Key in queries.** Search queries need the key inside MySQL. Since 2.0 it is passed as a bound
  parameter, never written into the SQL text, but with PDO's default emulated prepares it is still
  part of the statement the server receives. Do not enable the MySQL general log / slow log with
  full statements on databases that use the search helpers, and do not log query bindings.
  Failed queries are redacted: the validation rules throw
  `ESolution\DBEncryption\Exceptions\EncryptedQueryException`, and the package maps
  key-bearing `QueryException`s in Laravel's exception handler before they are logged or rendered.
  Tools that log *every* query with bindings (Telescope query watcher, Debugbar) will still see the key.
* **Recommendation:** use encryption v2 (above). It uses Laravel's authenticated encryption plus an
  HMAC blind index, and nothing secret goes into SQL.

All table/column names given to the search helpers and validation rules must match
`^[A-Za-z_][A-Za-z0-9_.]*$`, operators must be one of `=`, `!=`, `<>`, `like`, `not like`, and the
sort direction must be `asc` or `desc`; anything else throws `InvalidArgumentException`. Values and
the key are always bound.

This package registers no routes, so it defines no permissions.

## Schema Requirements

Encrypted values are usually longer than plain text values, sometimes much longer.
You may find that the column widths in your database tables need to be altered to
store the encrypted values generated by this package.

We highly recommend to alter your column types to `TEXT` or `LONGTEXT`

## Installation

### Step 1: Composer

Via Composer command line:

```bash
$ composer require elgibor-solution/laravel-database-encryption
```

The service provider is auto-discovered.

### Step 2: Publish the config (optional)

```bash
php artisan vendor:publish --tag=database-encryption-config
```

This writes `config/database-encryption.php` (config key `database-encryption`). An existing
`config/laravelDatabaseEncryption.php` from older versions keeps working (see Upgrading). The old generic `--tag=config` still works but is
deprecated and will be removed in the next major version.

The package has no migrations: you add the encrypted `TEXT` columns (and `<column>_bidx` columns for v2)
in your own migrations.

## Usage

Use the `EncryptedAttribute` trait in any Eloquent model that you wish to apply encryption
to and define a `protected $encryptable` array containing a list of the attributes to encrypt.

For example:

```php
    
    use ESolution\DBEncryption\Traits\EncryptedAttribute;

    class User extends Eloquent {
        use EncryptedAttribute;
       
        /**
         * The attributes that should be encrypted on save.
         *
         * @var array
         */
        protected $encryptable = [
            'first_name', 'last_name'
        ];
    }
```

By including the `EncryptedAttribute` trait, the `setAttribute()`, `getAttribute()` and `getAttributeFromArray()`
methods provided by Eloquent are overridden to include an additional step.

`Model::query()->pluck()` (values and keys) and `->value()` return decrypted values. Aliased columns
(`pluck('email as e')`) and the base query builder (`DB::table()`, `->toBase()`) return the stored
ciphertext.

### Searching Encrypted Fields Example:
Searching encrypted field can be done by calling the `whereEncrypted` and `orWhereEncrypted` functions
similar to laravel eloquent `where` and `orWhere`.


```php
    namespace App\Http\Controllers;

    use App\User;
    class UsersController extends Controller {
        public function index(Request $request)
        {
            $user = User::whereEncrypted('first_name','john')
                        ->orWhereEncrypted('last_name','!=','Doe')->firstOrFail();
            
            return $user;
        }
    }
```

### Encrypt your current data
 If you have current data in your database you can encrypt it with the following command.

```php 
php artisan encryptable:encryptModel 'App\User'
```
    
 Additionally you can decrypt it using the following commmand.
 
```php 
php artisan encryptable:decryptModel 'App\User'
```

 All three commands (`encryptModel`, `decryptModel`, `migrateToV2`) run on the model's database
 connection; pass `--connection=<name>` to use another one.

 The commands track progress in an `encrypted` flag column (created on first run). Eloquent sets
 `encrypted = 1` on create, and on update only when every encrypted value of the row is rewritten.
 `encryptModel` keeps values that are already ciphertext, so re-running it never encrypts twice.

 Note: You must implement first the `Encryptable` trait and set `$encryptable` attributes

### Exists and Unique Validation Rules
 If you are using exists and unique rules with encrypted values replace it with exists_encrypted and unique_encrypted 
    ```php      
      $validator = validator(['email'=>'foo@bar.com'], ['email'=>'exists_encrypted:users,email']);
      $validator = validator(['email'=>'foo@bar.com'], ['email'=>'unique_encrypted:users,email']);
    ```

## Upgrading

### To 2.2 (config key rename, non-breaking)

The config key is now `database-encryption` (file `config/database-encryption.php`), matching the
`database-encryption-config` publish tag and the package standard. The old key is deprecated and is removed
in the next major version:

* A published `config/laravelDatabaseEncryption.php` still works: at boot its values are merged on top of
  `database-encryption`. To migrate, rename the file to `config/database-encryption.php` (contents unchanged).
* Runtime changes keep working with either key. Every setting is read through `Encrypter::config()`: while
  the old key `laravelDatabaseEncryption.<setting>` is set (old published file, or
  `config(['laravelDatabaseEncryption.encrypt_key' => ...])` after boot, e.g. a per-tenant key) it wins;
  otherwise `database-encryption.<setting>` is used. So if you still have the old file published, a runtime
  write to the new key is ignored: write the old key, or rename the file first.
* Code that reads `config('laravelDatabaseEncryption.*')` itself gets values only if the old file is
  published; switch it to `database-encryption.*`.

### From 1.x to 2.0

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
  initializers work. `config('database-encryption.enable_encryption')` (before 2.2: `laravelDatabaseEncryption.enable_encryption`) is read on each access.
* `whereEncrypted`/`orWhereEncrypted` only accept `=`, `!=`, `<>`, `like`, `not like`;
  `orderByEncrypted` only `asc`/`desc`; column/table names must be plain identifiers
  (`table.column` is allowed and is now quoted as two identifiers).

## Frequently Asked Question
#### Can I search encrypted data?
YES! You will able to search on attributes which are encrypted by this package because.
If you need to search on data then use the `whereEncrypted` and `orWhereEncrypted` function:
```
    User::whereEncrypted('email','test@gmail.com')->orWhereEncrypted('email','test2@gmail.com')->firstOrFail();
```
It will automatically added on the eloquent once the model uses `EncryptedAttribute`

#### Can I encrypt all my `User` model data?
Aside from IDs you can encrypt everything you wan't

For example:
Logging-in on encrypted email
```
$user = User::whereEncrypted('email','test@gmail.com')->filter(function ($item) use ($request) {
        return Hash::check($password, $item->password);
    })->where('active',1)->first();
```

## Credits
This package was inspired from the following:
 [austinheap/laravel-database-encryption](https://github.com/austinheap/laravel-database-encryption)
 [magros/laravel-model-encryption](https://github.com/magros/laravel-model-encryption)
 [DustApplication/laravel-database-model-encryption](https://github.com/DustApplication/laravel-database-model-encryption.git)
 
## License
The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
