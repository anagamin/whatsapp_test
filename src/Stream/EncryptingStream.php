<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Stream;

use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\StreamInterface;
use WhatsApp\MediaCrypto\Crypto\KeyDeriver;
use WhatsApp\MediaCrypto\Crypto\WhatsAppMediaCrypto;
use WhatsApp\MediaCrypto\MediaType;
use WhatsApp\MediaCrypto\Streaming\WhatsAppSidecar;

/**
 * PSR-7 stream decorator that encrypts the wrapped stream using
 * WhatsApp media encryption (AES-CBC + HMAC-SHA256, HKDF key expansion).
 *
 * Implementation note:
 * - The ciphertext MAC depends on the whole encrypted payload, so we
 *   generate the full encrypted content lazily on first access.
 * - After generation, all StreamInterface calls delegate to the inner stream.
 */
final class EncryptingStream implements SidecarAwareStreamInterface
{
    private ?StreamInterface $inner = null;
    private ?string $sidecar = null;
    private readonly bool $generateSidecar;
    private WhatsAppMediaCrypto $crypto;
    private KeyDeriver $keyDeriver;

    public function __construct(
        private readonly StreamInterface $source,
        private readonly string $mediaKey,
        private readonly MediaType $type,
        bool $generateSidecar = false,
    ) {
        $this->generateSidecar = $generateSidecar;
        $this->keyDeriver = new KeyDeriver();
        $this->crypto = new WhatsAppMediaCrypto($this->keyDeriver);
    }

    private function ensureInner(): void
    {
        if ($this->inner !== null) {
            return;
        }

        $data = $this->readSourceFully();
        $encrypted = $this->crypto->encryptBytes($data, $this->mediaKey, $this->type);

        if ($this->generateSidecar) {
            $this->sidecar = (new WhatsAppSidecar($this->keyDeriver))
                ->generate($encrypted, $this->mediaKey, $this->type);
        }

        $this->inner = Utils::streamFor($encrypted);
    }

    private function readSourceFully(): string
    {
        if ($this->source->isSeekable()) {
            $pos = $this->source->tell();
            try {
                return $this->source->getContents();
            } finally {
                $this->source->seek($pos);
            }
        }

        return $this->source->getContents();
    }

    public function close()
    {
        $this->inner?->close();
        $this->source->close();
    }

    public function detach()
    {
        $innerDetached = $this->inner?->detach();
        $this->inner = null;
        return $innerDetached;
    }

    public function getSize()
    {
        $this->ensureInner();
        return $this->inner->getSize();
    }

    public function tell()
    {
        $this->ensureInner();
        return $this->inner->tell();
    }

    public function eof()
    {
        $this->ensureInner();
        return $this->inner->eof();
    }

    public function isSeekable()
    {
        // Inner generated stream is always seekable for strings.
        return true;
    }

    public function seek($offset, $whence = SEEK_SET)
    {
        $this->ensureInner();
        $this->inner->seek($offset, $whence);
    }

    public function rewind()
    {
        $this->ensureInner();
        $this->inner->rewind();
    }

    public function isWritable()
    {
        return false;
    }

    public function write($string)
    {
        throw new \RuntimeException('Stream is not writable.');
    }

    public function isReadable()
    {
        return true;
    }

    public function read($length)
    {
        $this->ensureInner();
        return $this->inner->read($length);
    }

    public function getContents()
    {
        $this->ensureInner();
        return $this->inner->getContents();
    }

    public function getMetadata($key = null)
    {
        $this->ensureInner();
        return $this->inner->getMetadata($key);
    }

    public function getSidecar(): ?string
    {
        $this->ensureInner();
        return $this->sidecar;
    }
}

