<?php

namespace ESolution\DBEncryption\Exceptions;

use RuntimeException;

/**
 * A v2 lookup hit a column that still has rows without a blind index. Searching only the index
 * would silently miss them (failed logins, duplicate "unique" values), so the lookup fails closed.
 */
class EncryptionMigrationPendingException extends RuntimeException
{
}
