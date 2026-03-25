<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Stream;

use Psr\Http\Message\StreamInterface;

/**
 * Optional capability for decrypting stream wrappers that can also provide
 * WhatsApp streaming "sidecar" bytes.
 */
interface SidecarAwareStreamInterface extends StreamInterface
{
    public function getSidecar(): ?string;
}

