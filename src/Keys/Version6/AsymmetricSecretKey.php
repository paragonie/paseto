<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Keys\Version6;

use Override;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\Paseto\Exception\PasetoException;
use ParagonIE\Paseto\Keys\Base\AsymmetricSecretKey as BaseSecretKey;
use ParagonIE\Paseto\Protocol\Version6;
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\PQCrypto\Compat;

/** @api */
class AsymmetricSecretKey extends BaseSecretKey
{
    public function __construct(string $keyData)
    {
        if (strlen($keyData) !== 32) {
            throw new PasetoException('ML-DSA secret keys must be 32-byte seeds.');
        }
        parent::__construct($keyData, new Version6());
    }

    #[Override]
    public static function generate(?ProtocolInterface $protocol = null): self
    {
        return new self(random_bytes(32));
    }

    #[Override]
    public function encode(): string
    {
        return Base64UrlSafe::encodeUnpadded($this->key);
    }

    #[Override]
    public static function fromEncodedString(string $encoded, ?ProtocolInterface $version = null): self
    {
        return new self(Base64UrlSafe::decodeNoPadding($encoded));
    }

    #[Override]
    public function getPublicKey(): AsymmetricPublicKey
    {
        $pair = Compat::mldsa44_seed_keypair($this->key);
        return new AsymmetricPublicKey($pair['verificationKey']->bytes());
    }

    #[Override]
    public function encodePem(): string
    {
        throw new PasetoException('PEM export is not supported for ML-DSA keys; use encode().');
    }

    #[Override]
    public static function importPem(string $pem, ?ProtocolInterface $protocol = null): self
    {
        throw new PasetoException('PEM import is not supported for ML-DSA keys; use fromEncodedString().');
    }
}
