<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Crypto;

use WhatsApp\MediaCrypto\Exceptions\InvalidMacException;
use WhatsApp\MediaCrypto\MediaType;

final class WhatsAppMediaCrypto
{
    public function __construct(private readonly KeyDeriver $keyDeriver)
    {
    }

    public static function generateMediaKey(): string
    {
        return random_bytes(32);
    }

    public function encryptBytes(string $plainData, string $mediaKey, MediaType $type): string
    {
        $derived = $this->keyDeriver->derive($mediaKey, $type);

        $enc = openssl_encrypt(
            $plainData,
            'aes-256-cbc',
            $derived->cipherKey,
            OPENSSL_RAW_DATA,
            $derived->iv
        );

        if ($enc === false) {
            // Should not happen :)
            throw new \RuntimeException('Encryption failed.');
        }

        $macFull = hash_hmac('sha256', $derived->iv . $enc, $derived->macKey, true);
        $mac = substr($macFull, 0, 10);

        return $enc . $mac;
    }

    public function decryptBytes(string $encryptedMediaData, string $mediaKey, MediaType $type): string
    {
        if (strlen($encryptedMediaData) < 10) {
            throw new \InvalidArgumentException('Encrypted media data is too short.');
        }

        $derived = $this->keyDeriver->derive($mediaKey, $type);

        $file = substr($encryptedMediaData, 0, -10);
        $mac = substr($encryptedMediaData, -10);

        $macFull = hash_hmac('sha256', $derived->iv . $file, $derived->macKey, true);
        $expectedMac = substr($macFull, 0, 10);

        if (!hash_equals($expectedMac, $mac)) {
            throw InvalidMacException::signatureMismatch();
        }

        $plain = openssl_decrypt(
            $file,
            'aes-256-cbc',
            $derived->cipherKey,
            OPENSSL_RAW_DATA,
            $derived->iv
        );

        if ($plain === false) {
            throw new \RuntimeException('Decryption failed.');
        }

        return $plain;
    }
}

