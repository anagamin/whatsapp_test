<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Crypto;

final class DerivedKeys
{
    public function __construct(
        public readonly string $iv,          // 16 bytes
        public readonly string $cipherKey,  // 32 bytes
        public readonly string $macKey,      // 32 bytes
        public readonly string $refKey,      // remaining bytes (unused)
    ) {
    }
}

