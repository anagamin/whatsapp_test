<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Streaming;

use WhatsApp\MediaCrypto\Crypto\KeyDeriver;
use WhatsApp\MediaCrypto\MediaType;

final class WhatsAppSidecar
{
    public function __construct(private readonly KeyDeriver $keyDeriver)
    {
    }

    /**
     * Generates WhatsApp "sidecar" bytes for streamable media (video/audio).
     *
     * Input format is the encrypted media data produced by encryptBytes():
     *   enc (ciphertext) + mac(10 bytes)
     *
     * Sidecar algorithm:
     * - derive keys using HKDF
 * - define data = iv + encryptedMediaData (iv is derived, not stored)
     * - for each chunk [n*64K, (n+1)*64K+16] sign it with macKey (HMAC-SHA256),
     *   take first 10 bytes, concatenate all pieces.
     */
    public function generate(string $encryptedMediaData, string $mediaKey, MediaType $type): string
    {
        if (strlen($encryptedMediaData) < 10) {
            throw new \InvalidArgumentException('Encrypted media data is too short.');
        }

        $derived = $this->keyDeriver->derive($mediaKey, $type);

        // IMPORTANT:
        // Sidecar chunk MACs are computed over "iv + encryptedMediaData",
        // where encryptedMediaData includes the final 10-byte MAC trailer.
        $data = $derived->iv . $encryptedMediaData;
        $totalLen = strlen($data);

        $chunkSize = 64 * 1024; // 64K
        $pieceLen = 10;

        $sidecar = '';
        for ($start = 0; $start < $totalLen; $start += $chunkSize) {
            $endExclusive = min($totalLen, ($start + $chunkSize + 16));
            $chunk = substr($data, $start, $endExclusive - $start);

            $macFull = hash_hmac('sha256', $chunk, $derived->macKey, true);
            $sidecar .= substr($macFull, 0, $pieceLen);
        }

        return $sidecar;
    }
}

