<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Traits;

use Exception;
use ParagonIE\Paseto\{
    KeyInterface,
    Util
};
use ParagonIE\Paseto\Exception\{
    ExceptionCode,
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
    SecurityException
};
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricPublicKey,
    AsymmetricSecretKey
};
use ParagonIE\Paseto\Parsing\{
    Header,
    PasetoMessage
};
use Override;
use Throwable;

/**
 * @interface ProtocolInterface
 */
trait PostQuantum
{
    abstract protected static function signDetached(
        string $message,
        string $seed
    ): string;
    abstract protected static function verifyDetached(
        string $message,
        string $signature,
        string $key
    ): bool;

    /**
     * @throws InvalidVersionException
     */
    protected static function checkKey(KeyInterface $key): void
    {
        if (get_class($key->getProtocol()) !== static::class) {
            throw new InvalidVersionException(
                'The given key is not intended for this version of PASETO.',
                ExceptionCode::WRONG_KEY_FOR_VERSION
            );
        }
    }

    /**
     * @throws InvalidPurposeException
     * @throws InvalidVersionException
     * @throws PasetoException
     * @throws SecurityException
     */
    protected static function parse(
        string $token,
        string $purpose,
        ?string $footer
    ): PasetoMessage {
        $parsed = PasetoMessage::fromString($token);
        $expected = static::header() . '.' . $purpose . '.';
        if (!hash_equals($expected, $parsed->header()->toString())) {
            throw new PasetoException(
                'Invalid message header.',
                ExceptionCode::INVALID_HEADER
            );
        }
        if ($footer !== null && !hash_equals($footer, $parsed->footer())) {
            throw new PasetoException(
                'Invalid message footer.',
                ExceptionCode::FOOTER_MISMATCH_EXPECTED
            );
        }
        return $parsed;
    }

    /**
     * @throws SecurityException
     * @throws PasetoException
     * @throws InvalidVersionException
     * @throws Exception
     */

    #[Override]
    public static function sign(
        string $data,
        AsymmetricSecretKey $key,
        string $footer = '',
        string $implicit = ''
    ): string {
        static::checkKey($key);
        if (strlen($key->raw()) !== 32) {
            throw new PasetoException('ML-DSA secret keys must be 32-byte seeds.');
        }
        $publicKey = AsymmetricSecretKey::newVersionKey(
            $key->raw(),
            $key->getProtocol()
        )->getPublicKey()->raw();
        $header = static::header() . '.public.';
        $signature = static::signDetached(
            Util::preAuthEncode(
                $publicKey,
                $header,
                $data,
                $footer,
                $implicit
            ),
            $key->raw()
        );
        return (new PasetoMessage(
            Header::fromString($header),
            $data . $signature,
            $footer
        ))->toString();
    }

    /**
     * @throws SecurityException
     * @throws PasetoException
     * @throws InvalidVersionException
     */
    #[Override]
    public static function verify(
        string $signMsg,
        AsymmetricPublicKey $key,
        ?string $footer = null,
        string $implicit = ''
    ): string {
        static::checkKey($key);
        if (strlen($key->raw()) !== static::PUBLIC_KEY_SIZE) {
            throw new PasetoException('Invalid public key length.');
        }
        $parsed = static::parse($signMsg, 'public', $footer);
        $decoded = $parsed->payload();
        if (strlen($decoded) < static::SIGNATURE_SIZE) {
            throw new PasetoException(
                'Invalid message length.',
                ExceptionCode::INVALID_MESSAGE_LENGTH
            );
        }
        $message = substr($decoded, 0, strlen($decoded) - static::SIGNATURE_SIZE);
        $signature = substr($decoded, -static::SIGNATURE_SIZE);
        try {
            $valid = static::verifyDetached(
                Util::preAuthEncode(
                    $key->raw(),
                    $parsed->header()->toString(),
                    $message,
                    $parsed->footer(),
                    $implicit
                ),
                $signature,
                $key->raw()
            );
        } catch (Throwable $ex) {
            throw new SecurityException(
                'Invalid signature for this message.',
                ExceptionCode::INVALID_SIGNATURE,
                $ex
            );
        }
        if (!$valid) {
            throw new SecurityException(
                'Invalid signature for this message.',
                ExceptionCode::INVALID_SIGNATURE
            );
        }
        return $message;
    }
}
