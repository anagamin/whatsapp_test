<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Crypto;

use WhatsApp\MediaCrypto\Exceptions\InvalidMediaKeyException;
use WhatsApp\MediaCrypto\MediaType;

final class KeyDeriver
{
    public const EXPANDED_KEY_LENGTH = 112;

    public function derive(string $mediaKey, MediaType $type): DerivedKeys
    {
        if (strlen($mediaKey) !== 32) {
            throw InvalidMediaKeyException::mediaKeyMustBe32Bytes();
        }

        $applicationInfo = $type->applicationInfo();

        // WhatsApp media HKDF-SHA256 implementation:
        // PRK = HMAC-SHA256(key=0x00..00 (32 bytes), msg=mediaKey)
        // T(1) = HMAC-SHA256(key=PRK, msg=T(0) + applicationInfo + 0x01) where T(0) = ''.
        // T(i) = HMAC-SHA256(key=PRK, msg=T(i-1) + applicationInfo + i)
        // keyStream = T(1) || T(2) || ...
        $zeroKey = str_repeat("\0", 32);
        $prk = hash_hmac('sha256', $mediaKey, $zeroKey, true);

        $keyStream = '';
        $keyBlock = '';
        $blockIndex = 1;
        while (strlen($keyStream) < self::EXPANDED_KEY_LENGTH) {
            $counterByte = chr($blockIndex);
            $keyBlock = hash_hmac(
                'sha256',
                $keyBlock . $applicationInfo . $counterByte,
                $prk,
                true
            );
            $keyStream .= $keyBlock;
            $blockIndex++;
        }

        $mediaKeyExpanded = substr($keyStream, 0, self::EXPANDED_KEY_LENGTH);

        // 112 bytes split:
        // iv: 16
        // cipherKey: 32
        // macKey: 32
        // refKey: 32 (unused)
        $iv = substr($mediaKeyExpanded, 0, 16);
        $cipherKey = substr($mediaKeyExpanded, 16, 32);
        $macKey = substr($mediaKeyExpanded, 48, 32);
        $refKey = substr($mediaKeyExpanded, 80);

        return new DerivedKeys($iv, $cipherKey, $macKey, $refKey);
    }
}

