<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Exceptions;

use InvalidArgumentException;

final class InvalidMediaKeyException extends InvalidArgumentException
{
    public static function mediaKeyMustBe32Bytes(): self
    {
        return new self('mediaKey must be exactly 32 bytes.');
    }
}

