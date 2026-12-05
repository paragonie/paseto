<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Keys\Version5;

use Override;
use ParagonIE\Paseto\Keys\Base\SymmetricKey as BaseSymmetricKey;
use ParagonIE\Paseto\Protocol\Version5;
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\ConstantTime\Base64UrlSafe;

/** @api */
class SymmetricKey extends BaseSymmetricKey
{
    public function __construct(string $keyMaterial)
    {
        parent::__construct($keyMaterial, new Version5());
    }

    #[Override]
    public static function generate(?ProtocolInterface $protocol = null): self
    {
        return new self(random_bytes(32));
    }

    #[Override]
    public static function fromEncodedString(
        string $encoded,
        ?ProtocolInterface $version = null
    ): self {
        return new self(Base64UrlSafe::decodeNoPadding($encoded));
    }
}
