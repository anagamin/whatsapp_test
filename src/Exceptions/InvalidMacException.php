<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Exceptions;

use RuntimeException;

final class InvalidMacException extends RuntimeException
{
    public static function signatureMismatch(): self
    {
        return new self('Media MAC verification failed.');
    }
}

