<?php

return [
    'enable_encryption' => true,

    // Default format for models without a `$encryptionVersion` property.
    // 1 = legacy AES-128-ECB, searchable in MySQL via AES_DECRYPT (kept for existing data).
    // 2 = Laravel Crypt (APP_KEY, authenticated encryption) + HMAC blind index columns. Recommended.
    'version' => (int) env('DB_ENCRYPTION_VERSION', 1),

    // v2 only: secret for the `<column>_bidx` HMAC-SHA256 blind index. Must be different from APP_KEY,
    // at least 32 bytes ("base64:..." accepted). Changing it invalidates every blind index.
    'index_key' => env('DB_ENCRYPTION_INDEX_KEY'),

    // v1 only.
    'encrypt_method' => 'aes-128-ecb',
    'encrypt_key' => env('APP_KEY', null),
];
