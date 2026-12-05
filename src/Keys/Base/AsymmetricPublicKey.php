<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Keys\Base;

use Exception;
use FG\ASN1\Exception\ParserException;
use ParagonIE\Paseto\{
    Exception\ExceptionCode,
    Exception\InvalidVersionException,
    Exception\PasetoException,
    ProtocolInterface,
    ReceivingKey,
    Util
};
use Override;
use ParagonIE\Paseto\Keys\{
    Version3\AsymmetricPublicKey as V3AsymmetricPublicKey,
    Version4\AsymmetricPublicKey as V4AsymmetricPublicKey,
    Version5\AsymmetricPublicKey as V5AsymmetricPublicKey,
    Version6\AsymmetricPublicKey as V6AsymmetricPublicKey
};
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};
use TypeError;
use function hash_equals;

/**
 * Class AsymmetricPublicKey
 * @package ParagonIE\Paseto\Keys
 */
abstract class AsymmetricPublicKey implements ReceivingKey
{
    protected string $key;
    protected ProtocolInterface $protocol;

    /**
     * AsymmetricPublicKey constructor.
     *
     * @param string $keyMaterial
     * @param ProtocolInterface $protocol
     *
     * @throws Exception
     */
    protected function __construct(
        string $keyMaterial,
        ProtocolInterface $protocol
    ) {
        $this->key = $keyMaterial;
        $this->protocol = $protocol;
    }

    /**
     * Wipe secrets before freeing memory
     */
    public function __destruct()
    {
        Util::wipe($this->key);
    }

    /**
     * Initialize a v3 public key.
     *
     * @param string $keyMaterial
     * @return V3AsymmetricPublicKey
     *
     * @throws Exception
     */
    public static function v3(string $keyMaterial): V3AsymmetricPublicKey
    {
        return new V3AsymmetricPublicKey($keyMaterial);
    }

    /**
     * Initialize a v4 public key.
     *
     * @param string $keyMaterial
     * @return V4AsymmetricPublicKey
     *
     * @throws Exception
     */
    public static function v4(string $keyMaterial): V4AsymmetricPublicKey
    {
        return new V4AsymmetricPublicKey($keyMaterial);
    }

    /**
     * Initialize a v5 public key.
     *
     * @param string $keyMaterial
     * @return V5AsymmetricPublicKey
     *
     * @throws Exception
     */
    public static function v5(string $keyMaterial): V5AsymmetricPublicKey
    {
        return new V5AsymmetricPublicKey($keyMaterial);
    }

    /**
     * Initialize a v6 public key.
     *
     * @param string $keyMaterial
     * @return V6AsymmetricPublicKey
     *
     * @throws Exception
     */
    public static function v6(string $keyMaterial): V6AsymmetricPublicKey
    {
        return new V6AsymmetricPublicKey($keyMaterial);
    }

    /**
     * Initialize a public key.
     *
     * @param string $keyMaterial
     * @param ?ProtocolInterface $protocol
     * @return self
     *
     * @throws Exception
     */
    public static function newVersionKey(
        string $keyMaterial,
        ?ProtocolInterface $protocol = null,
    ): self {
        $protocol = $protocol ?? new Version6();
        if (hash_equals($protocol::header(), Version3::HEADER)) {
            return new V3AsymmetricPublicKey($keyMaterial);
        }
        if (hash_equals($protocol::header(), Version4::HEADER)) {
            return new V4AsymmetricPublicKey($keyMaterial);
        }
        if (hash_equals($protocol::header(), Version5::HEADER)) {
            return new V5AsymmetricPublicKey($keyMaterial);
        }
        return new V6AsymmetricPublicKey($keyMaterial);
    }

    /**
     * Returns the base64url-encoded public key.
     *
     * @return string
     *
     * @throws TypeError
     * @throws PasetoException
     */
    abstract public function encode(): string;

    /**
     * Return a PEM-encoded public key
     *
     * @return string
     */
    abstract public function encodePem(): string;

    /**
     * Initialize a public key from a base64url-encoded string.
     *
     * @param string $encoded
     * @param ProtocolInterface|null $version
     * @return self
     *
     * @throws Exception
     * @throws TypeError
     */
    public static function fromEncodedString(
        string $encoded,
        ?ProtocolInterface $version = null,
    ): self {
        if (!$version) {
            $version = new Version6();
        }
        if (hash_equals($version::header(), Version3::HEADER)) {
            return V3AsymmetricPublicKey::fromEncodedString($encoded, $version);
        } elseif (hash_equals($version::header(), Version4::HEADER)) {
            return V4AsymmetricPublicKey::fromEncodedString($encoded);
        } elseif (hash_equals($version::header(), Version5::HEADER)) {
            return V5AsymmetricPublicKey::fromEncodedString($encoded);
        } else {
            return V6AsymmetricPublicKey::fromEncodedString($encoded, $version);
        }
    }


    /**
     * @param string $pem
     * @param ProtocolInterface|null $protocol
     * @return self
     *
     * @throws Exception
     */
    public static function importPem(string $pem, ?ProtocolInterface $protocol = null): self
    {
        $protocol = $protocol ?? new Version6();

        if ($protocol instanceof Version3) {
            return V3AsymmetricPublicKey::importPem($pem);
        }
        if ($protocol instanceof Version4) {
            return V4AsymmetricPublicKey::importPem($pem);
        }
        if ($protocol instanceof Version5) {
            return V5AsymmetricPublicKey::importPem($pem);
        }
        if ($protocol instanceof Version6) {
            return V6AsymmetricPublicKey::importPem($pem);
        }
        throw new InvalidVersionException('Unexpected protocol version');
    }

    /**
     * @return string
     * @throws ParserException
     */
    abstract public function toHexString(): string;

    /**
     * Get the version of PASETO that this key is intended for.
     *
     * @return ProtocolInterface
     */
    #[Override]
    public function getProtocol(): ProtocolInterface
    {
        return $this->protocol;
    }

    /**
     * @param ProtocolInterface $protocol
     * @return bool
     */
    public function isForVersion(ProtocolInterface $protocol): bool
    {
        return $this->protocol instanceof $protocol;
    }

    /**
     * Get the raw key contents.
     *
     * @return string
     */
    #[Override]
    public function raw(): string
    {
        return $this->key;
    }

    /**
     * @return array
     */
    #[Override]
    public function __debugInfo()
    {
        return [];
    }
}
