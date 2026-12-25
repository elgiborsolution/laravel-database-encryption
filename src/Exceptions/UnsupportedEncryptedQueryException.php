<?php

namespace ESolution\DBEncryption\Exceptions;

use LogicException;

/**
 * Thrown for queries v2 (blind index) attributes cannot answer: LIKE / partial match and ordering.
 */
class UnsupportedEncryptedQueryException extends LogicException
{
}
