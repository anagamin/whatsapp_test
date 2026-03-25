<?php

declare(strict_types=1);

$autoload = function (string $class): void {
    $prefix = 'WhatsApp\\MediaCrypto\\';
    if (str_starts_with($class, $prefix) === false) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $path = __DIR__ . '/../src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($path)) {
        require $path;
    }
};

spl_autoload_register($autoload);

use WhatsApp\MediaCrypto\Crypto\KeyDeriver;
use WhatsApp\MediaCrypto\Crypto\WhatsAppMediaCrypto;
use WhatsApp\MediaCrypto\MediaType;
use WhatsApp\MediaCrypto\Streaming\WhatsAppSidecar;

$samplesDir = __DIR__ . '/../samples';
$crypto = new WhatsAppMediaCrypto(new KeyDeriver());

foreach ([MediaType::IMAGE, MediaType::VIDEO, MediaType::AUDIO] as $type) {
    $key = file_get_contents($samplesDir . DIRECTORY_SEPARATOR . $type->value . '.key');
    $plain = file_get_contents($samplesDir . DIRECTORY_SEPARATOR . $type->value . '.original');
    $expectedEncrypted = file_get_contents($samplesDir . DIRECTORY_SEPARATOR . $type->value . '.encrypted');

    if ($key === false || $plain === false || $expectedEncrypted === false) {
        throw new RuntimeException('Failed reading sample files.');
    }

    $encrypted = $crypto->encryptBytes($plain, $key, $type);
    if ($encrypted !== $expectedEncrypted) {
        throw new RuntimeException('Encrypt mismatch for ' . $type->value);
    }

    $decrypted = $crypto->decryptBytes($expectedEncrypted, $key, $type);
    if ($decrypted !== $plain) {
        throw new RuntimeException('Decrypt mismatch for ' . $type->value);
    }

    echo "OK {$type->value}\n";
}

$video = MediaType::VIDEO;
$key = file_get_contents($samplesDir . DIRECTORY_SEPARATOR . $video->value . '.key');
$encrypted = file_get_contents($samplesDir . DIRECTORY_SEPARATOR . $video->value . '.encrypted');
$expectedSidecar = file_get_contents($samplesDir . DIRECTORY_SEPARATOR . $video->value . '.sidecar');

if ($key === false || $encrypted === false || $expectedSidecar === false) {
    throw new RuntimeException('Failed reading sample files.');
}

$sidecar = (new WhatsAppSidecar(new KeyDeriver()))->generate($encrypted, $key, $video);
if ($sidecar !== $expectedSidecar) {
    throw new RuntimeException('Sidecar mismatch for VIDEO');
}

echo "OK sidecar\n";

