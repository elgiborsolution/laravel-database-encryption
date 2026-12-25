# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased] - 2.0.0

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
- Encrypt/decrypt commands restore the encryption switch when done.

### Changed
- Requires PHP ^8.2 and Laravel (illuminate/*) ^12.0|^13.0.
- Tests run on Orchestra Testbench with SQLite; MySQL-only search tests run when `DB_CONNECTION=mysql` (CI has a MySQL 8 job).
- GitHub Actions CI replaces Travis.

### Added
- MIT `LICENSE.md`.
