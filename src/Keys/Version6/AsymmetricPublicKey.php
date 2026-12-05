<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Keys\Version6;

use ParagonIE\ConstantTime\{
    Base64UrlSafe,
    Hex
};
use Override;
use ParagonIE\Paseto\Exception\PasetoException;
use ParagonIE\Paseto\Keys\Base\AsymmetricPublicKey as BasePublicKey;
use ParagonIE\Paseto\Protocol\Version6;
use ParagonIE\Paseto\ProtocolInterface;

/** @api */
class AsymmetricPublicKey extends BasePublicKey
{
    public function __construct(string $keyData)
    {
        if (strlen($keyData) === Version6::PUBLIC_KEY_SIZE * 2) {
            $keyData = Hex::decode($keyData);
        }
        if (strlen($keyData) !== Version6::PUBLIC_KEY_SIZE) {
            throw new PasetoException('ML-DSA-44 public keys must be 1312 bytes long.');
        }
        parent::__construct($keyData, new Version6());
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
    public function toHexString(): string
    {
        return Hex::encode($this->key);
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
