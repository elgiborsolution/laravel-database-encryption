<?php

namespace ESolution\DBEncryption\Exceptions;

use ESolution\DBEncryption\Encrypter;
use Illuminate\Database\QueryException;
use RuntimeException;

/**
 * A QueryException whose message had the derived encryption key removed.
 * The original exception is deliberately NOT kept as "previous": its message
 * (and the PDO message behind it) contains the key.
 */
class EncryptedQueryException extends RuntimeException
{
    /**
     * Returns a redacted copy when $e's message contains the key, otherwise $e unchanged.
     */
    public static function redact(QueryException $e): QueryException|self
    {
        try {
            $key = Encrypter::getKey();
        } catch (\Throwable) {
            return $e; // no v1 key configured, nothing to redact
        }

        if (! str_contains($e->getMessage(), $key)) {
            return $e;
        }

        return new self(str_replace($key, '[redacted]', $e->getMessage()), (int) $e->getCode());
    }
}
