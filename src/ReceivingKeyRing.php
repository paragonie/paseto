<?php
declare(strict_types=1);
namespace ParagonIE\Paseto;

use ParagonIE\Paseto\Exception\{
    InvalidKeyException,
    PasetoException
};
use ParagonIE\Paseto\Traits\MultiKeyTrait;

/**
 * @api
 */
class ReceivingKeyRing implements KeyRingInterface, ReceivingKey
{
    use MultiKeyTrait;

    const string KEY_TYPE = ReceivingKey::class;

    /** @var array<array-key, ReceivingKey> */
    protected array $keys = [];

    /**
     * Add a key to this KeyID.
     *
     * @param string $keyId
     * @param ReceivingKey $key
     * @return static
     *
     * @throws InvalidKeyException
     * @throws PasetoException
     */
    public function addKey(string $keyId, ReceivingKey $key): self
    {
        $this->typeCheckKey($key);
        $this->keys[$keyId] = $key;
        return $this;
    }
}
