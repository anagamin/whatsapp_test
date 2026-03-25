<?php

declare(strict_types=1);

namespace WhatsApp\MediaCrypto\Tests;

use GuzzleHttp\Psr7\Utils;
use PHPUnit\Framework\TestCase;
use WhatsApp\MediaCrypto\Crypto\KeyDeriver;
use WhatsApp\MediaCrypto\Crypto\WhatsAppMediaCrypto;
use WhatsApp\MediaCrypto\Exceptions\InvalidMacException;
use WhatsApp\MediaCrypto\MediaType;
use WhatsApp\MediaCrypto\Stream\DecryptingStream;
use WhatsApp\MediaCrypto\Stream\EncryptingStream;

final class WhatsAppMediaCryptoTest extends TestCase
{
    private string $samplesDir;

    protected function setUp(): void
    {
        $this->samplesDir = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'samples';
    }

    /**
     * @dataProvider mediaTypesProvider
     */
    public function testEncryptDecryptMatchesSamples(MediaType $type): void
    {
        $key = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.key');
        $plain = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.original');
        $expectedEncrypted = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.encrypted');

        self::assertNotFalse($key);
        self::assertNotFalse($plain);
        self::assertNotFalse($expectedEncrypted);

        $sourceStream = Utils::streamFor($plain);
        $encryptStream = new EncryptingStream($sourceStream, $key, $type);
        $actualEncrypted = $encryptStream->getContents();

        self::assertSame($expectedEncrypted, $actualEncrypted);

        $encryptedStream = Utils::streamFor($actualEncrypted);
        $decryptStream = new DecryptingStream($encryptedStream, $key, $type);
        $actualPlain = $decryptStream->getContents();

        self::assertSame($plain, $actualPlain);
    }

    public function testSidecarMatchesSamplesForVideo(): void
    {
        $type = MediaType::VIDEO;

        $key = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.key');
        $plain = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.original');
        $encrypted = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.encrypted');
        $expectedSidecar = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.sidecar');

        self::assertNotFalse($key);
        self::assertNotFalse($plain);
        self::assertNotFalse($encrypted);
        self::assertNotFalse($expectedSidecar);

        // Decryption sidecar.
        $encryptedStream = Utils::streamFor($encrypted);
        $decryptStream = new DecryptingStream($encryptedStream, $key, $type, true);

        $sidecar = $decryptStream->getSidecar();
        self::assertSame($expectedSidecar, $sidecar);

        // Encryption sidecar (should match without any extra reads from the source stream).
        $plainStream = Utils::streamFor($plain);
        $encryptStream = new EncryptingStream($plainStream, $key, $type, true);
        $encryptStream->getContents(); // drain encrypted bytes so the stream is fully generated
        $sidecarFromEncryption = $encryptStream->getSidecar();

        self::assertSame($expectedSidecar, $sidecarFromEncryption);
    }

    public function testMacValidationFailsForTamperedData(): void
    {
        $type = MediaType::IMAGE;

        $key = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.key');
        $encrypted = file_get_contents($this->samplesDir . DIRECTORY_SEPARATOR . $type->value . '.encrypted');

        self::assertNotFalse($key);
        self::assertNotFalse($encrypted);

        // Tamper with the last byte of the truncated 10-byte MAC.
        $tampered = substr($encrypted, 0, -1) . chr(ord($encrypted[-1]) ^ 0x01);

        $encryptedStream = Utils::streamFor($tampered);
        $decryptStream = new DecryptingStream($encryptedStream, $key, $type);

        $this->expectException(InvalidMacException::class);
        $decryptStream->getContents();
    }

    public function mediaTypesProvider(): array
    {
        return [
            [MediaType::IMAGE],
            [MediaType::VIDEO],
            [MediaType::AUDIO],
        ];
    }
}

