<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Tests;

use Exception;
use ParagonIE\Paseto\Exception\PasetoException;
use ParagonIE\Paseto\KeyInterface;
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Keys\Base\AsymmetricSecretKey;
use ParagonIE\Paseto\Keys\Base\SymmetricKey;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TypeError;

class LucidityTest extends TestCase
{
    public static function luciditySymmetric(): array
    {
        $versions = [new Version3(), new Version4(), new Version5(), new Version6()];
        $cases = [];
        foreach ($versions as $protocol) {
            $valid = $protocol::generateSymmetricKey();
            $secret = $protocol::generateAsymmetricSecretKey();
            $cases[$protocol::header() . ' public key'] = [$protocol, $valid, $secret->getPublicKey()];
            $cases[$protocol::header() . ' secret key'] = [$protocol, $valid, $secret];
            foreach ($versions as $other) {
                if ($protocol::class !== $other::class) {
                    // Identical key bytes must still be rejected when bound to a different version.
                    $cases[$protocol::header() . ' / ' . $other::header()] = [
                        $protocol, $valid, new SymmetricKey($valid->raw(), $other)
                    ];
                }
            }
        }
        return $cases;
    }

    /**
     * @param ProtocolInterface $protocol
     * @param KeyInterface $validKey
     * @param KeyInterface $invalidKey
     *
     * @throws Exception
     * @throws PasetoException
     */
    #[DataProvider('luciditySymmetric')]
    public function testLocalLucidity(
        ProtocolInterface $protocol,
        KeyInterface $validKey,
        KeyInterface $invalidKey
    ) {
        $this->assertInstanceOf(SymmetricKey::class, $validKey);
        $dummy = '{"test":true}';
        $encode = $protocol::encrypt($dummy, $validKey);
        $decode = $protocol::decrypt($encode, $validKey);
        $this->assertSame($decode, $dummy);

        $this->expectException(PasetoException::class);
        try {
            $protocol::decrypt($encode, $invalidKey);
        } catch (TypeError $ex) {
            throw new PasetoException('TypeError', 0, $ex);
        }
    }

    #[DataProvider('luciditySymmetric')]
    public function testEncryptLucidity(
        ProtocolInterface $protocol,
        KeyInterface $validKey,
        KeyInterface $invalidKey
    ): void {
        $this->expectException(PasetoException::class);
        try {
            $protocol::encrypt('{"test":true}', $invalidKey);
        } catch (TypeError $ex) {
            throw new PasetoException('TypeError', 0, $ex);
        }
    }

    public static function lucidityAsymmetric(): array
    {
        $versions = [new Version3(), new Version4(), new Version5(), new Version6()];
        $keys = [];
        foreach ($versions as $protocol) {
            $keys[$protocol::header()] = $protocol::generateAsymmetricSecretKey();
        }
        $cases = [];
        foreach ($versions as $protocol) {
            foreach ($versions as $other) {
                if ($protocol::class !== $other::class) {
                    $cases[$protocol::header() . ' / ' . $other::header()] = [
                        $protocol, $keys[$protocol::header()], $keys[$other::header()]
                    ];
                }
            }
        }
        return $cases;
    }

    #[DataProvider('lucidityAsymmetric')]
    public function testSignLucidity(
        ProtocolInterface $protocol,
        AsymmetricSecretKey $validKey,
        AsymmetricSecretKey $invalidKey
    ): void {
        $this->expectException(PasetoException::class);
        $protocol::sign('{"test":true}', $invalidKey);
    }

    /**
     * @throws Exception
     */
    #[DataProvider('lucidityAsymmetric')]
    public function testVerifyLucidity(
        ProtocolInterface $protocol,
        AsymmetricSecretKey $validKey,
        AsymmetricSecretKey $invalidKey
    ): void {
        $message = '{"test":true}';
        $signed = $protocol::sign($message, $validKey);
        $this->assertSame($message, $protocol::verify($signed, $validKey->getPublicKey()));
        $this->expectException(PasetoException::class);
        $protocol::verify($signed, $invalidKey->getPublicKey());
    }
}
