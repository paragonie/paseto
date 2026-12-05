<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Protocol;

use Exception;
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricSecretKey,
    SymmetricKey
};
use ParagonIE\Paseto\Keys\Version6\SymmetricKey as VersionSymmetricKey;
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Traits\PostQuantum;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\Paseto\Exception\{
    ExceptionCode,
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
    SecurityException
};
use ParagonIE\Paseto\Parsing\{
    Header,
    PasetoMessage
};
use ParagonIE\Paseto\Util;
use Override;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use Random\RandomException;
use SodiumException;

/** @api */
class Version6 implements ProtocolInterface
{
    use PostQuantum;

    public const int SYMMETRIC_KEY_BYTES = 32;
    /** Size of the random token nonce n, before deriving the cipher nonce n2. */
    public const int NONCE_SIZE = 32;
    public const string HEADER = 'v6';
    public const int MAC_SIZE = 32;
    public const int PUBLIC_KEY_SIZE = 1312;
    public const int SIGNATURE_SIZE = 2420;

    public function __construct()
    {}

    /**
     * @return AsymmetricSecretKey
     * @throws RandomException
     * @throws Exception
     */
    #[Override]
    public static function generateAsymmetricSecretKey(): AsymmetricSecretKey
    {
        return AsymmetricSecretKey::newVersionKey(
            random_bytes(32),
            new Version6()
        );
    }

    /**
     * @throws RandomException
     * @throws PasetoException
     */
    #[Override]
    public static function generateSymmetricKey(): SymmetricKey
    {
        return new VersionSymmetricKey(random_bytes(32));
    }

    #[Override]
    public static function header(): string
    {
        return static::HEADER;
    }

    #[Override]
    public static function supportsImplicitAssertions(): bool
    {
        return true;
    }

    #[Override]
    public static function getSymmetricKeyByteLength(): int
    {
        return self::SYMMETRIC_KEY_BYTES;
    }

    /**
     * @throws SecurityException
     * @throws RandomException
     * @throws SodiumException
     * @throws InvalidVersionException
     * @throws PasetoException
     */
    #[Override]
    public static function encrypt(
        string $data,
        SymmetricKey $key,
        string $footer = '',
        string $implicit = ''
    ): string {
        return static::__encrypt($data, $key, $footer, $implicit);
    }

    /**
     * @throws InvalidVersionException
     * @throws PasetoException
     * @throws RandomException
     * @throws SecurityException
     * @throws SodiumException
     */
    protected static function __encrypt(
        string $data,
        SymmetricKey $key,
        string $footer = '',
        string $implicit = '',
        string $nonceForUnitTesting = ''
    ): string {
        return static::aeadEncrypt(
            $data,
            static::header() . '.local.',
            $key,
            $footer,
            $implicit,
            $nonceForUnitTesting
        );
    }

    /**
     * @throws InvalidVersionException
     * @throws PasetoException
     * @throws RandomException
     * @throws SecurityException
     * @throws SodiumException
     */
    public static function aeadEncrypt(
        string $plaintext,
        string $header,
        SymmetricKey $key,
        string $footer = '',
        string $implicit = '',
        string $nonceForUnitTesting = ''
    ): string {
        static::checkKey($key);
        if ($header !== static::header() . '.local.' || strlen($key->raw()) !== 32) {
            throw new PasetoException(
                'Invalid header or key length.',
                ExceptionCode::INVALID_HEADER
            );
        }
        $nonce = $nonceForUnitTesting === '' ? random_bytes(self::NONCE_SIZE) : $nonceForUnitTesting;
        if (strlen($nonce) !== self::NONCE_SIZE) {
            throw new PasetoException(
                'Invalid nonce length.',
                ExceptionCode::INVALID_MESSAGE_LENGTH
            );
        }
        [$encKey, $authKey, $nonce2] = $key->splitV4($nonce);
        try {
            $ciphertext = sodium_crypto_stream_xchacha20_xor($plaintext, $nonce2, $encKey);
            $preAuth = Util::preAuthEncode(
                $header,
                $nonce,
                $ciphertext,
                $footer,
                $implicit
            );
            $mac = sodium_crypto_generichash($preAuth, $authKey, 32);
        } finally {
            Util::wipe($encKey);
            Util::wipe($authKey);
        }
        return (new PasetoMessage(
            Header::fromString($header),
            $nonce . $ciphertext . $mac,
            $footer
        ))->toString();
    }

    /**
     * @throws InvalidPurposeException
     * @throws InvalidVersionException
     * @throws PasetoException
     * @throws SecurityException
     * @throws SodiumException
     */
    #[Override]
    public static function decrypt(
        string $data,
        SymmetricKey $key,
        ?string $footer = null,
        string $implicit = ''
    ): string {
        static::checkKey($key);
        if (strlen($key->raw()) !== 32) {
            throw new PasetoException('Invalid key length.');
        }
        $parsed = static::parse($data, 'local', $footer);
        $decoded = $parsed->payload();
        if (strlen($decoded) < self::NONCE_SIZE + static::MAC_SIZE) {
            throw new PasetoException(
                'Invalid message length.',
                ExceptionCode::INVALID_MESSAGE_LENGTH
            );
        }
        $nonce = substr($decoded, 0, self::NONCE_SIZE);
        $ciphertext = substr(
            $decoded,
            self::NONCE_SIZE,
            strlen($decoded) - self::NONCE_SIZE - static::MAC_SIZE
        );
        $mac = substr($decoded, -static::MAC_SIZE);
        [$encKey, $authKey, $nonce2] = $key->splitV4($nonce);
        try {
            $preAuth = Util::preAuthEncode(
                $parsed->header()->toString(),
                $nonce,
                $ciphertext,
                $parsed->footer(),
                $implicit
            );
            $calc = sodium_crypto_generichash($preAuth, $authKey, 32);
            if (!hash_equals($calc, $mac)) {
                throw new SecurityException(
                    'Invalid MAC for given ciphertext.',
                    ExceptionCode::INVALID_MAC
                );
            }
            return sodium_crypto_stream_xchacha20_xor($ciphertext, $nonce2, $encKey);
        } finally {
            Util::wipe($encKey);
            Util::wipe($authKey);
        }
    }


    /**
     * @throws MLDSAInternalException
     */
    #[Override]
    protected static function signDetached(string $message, string $seed): string
    {
        return Compat::mldsa44_sign($seed, $message, '')->bytes();
    }

    /**
     * @throws MLDSAInternalException
     */
    #[Override]
    protected static function verifyDetached(string $message, string $signature, string $key): bool
    {
        return Compat::mldsa44_verify($key, $signature, $message, '');
    }
}
