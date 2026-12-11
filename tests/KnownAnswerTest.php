<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Tests;

use Exception;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricPublicKey,
    AsymmetricSecretKey,
    SymmetricKey
};
use ParagonIE\Paseto\Protocol\{Version3, Version4, Version5, Version6};
use ParagonIE\Paseto\ProtocolInterface;
use PHPUnit\Framework\TestCase;
use SodiumException;

/**
 * Class KnownAnswerTest
 * @package ParagonIE\Paseto\Tests
 */
class KnownAnswerTest extends TestCase
{
    private string $cacheKey = '';
    /** @var array<string, AsymmetricPublicKey|SymmetricKey> */
    private array $keys = [];
    private string $dir = '';

    public function setUp(): void
    {
        $this->cacheKey = sodium_crypto_shorthash_keygen();
        $this->dir = __DIR__ . '/test-vectors';
    }

    /**
     * @throws SodiumException
     */
    public function testV3(): void
    {
        $contents = json_decode(file_get_contents($this->dir . '/v3.json'), true);
        if (!is_array($contents)) {
            $this->markTestSkipped('Could not load test vector file');
        }
        $this->genericTests(new Version3(), $contents['tests']);
    }

    /**
     * @throws SodiumException
     * @throws Exception
     */
    public function testV4(): void
    {
        $contents = json_decode(file_get_contents($this->dir . '/v4.json'), true);
        if (!is_array($contents)) {
            $this->markTestSkipped('Could not load test vector file');
        }

        $this->genericTests(new Version4(), $contents['tests']);
    }

    /**
     * @throws Exception
     */
    public function testV5(): void
    {
        $contents = json_decode(file_get_contents($this->dir . '/v5.json'), true, 512, JSON_THROW_ON_ERROR);
        $this->genericTests(new Version5(), $contents['tests']);
    }

    /**
     * @throws Exception
     */
    public function testV6(): void
    {
        $contents = json_decode(file_get_contents($this->dir . '/v6.json'), true, 512, JSON_THROW_ON_ERROR);
        $this->genericTests(new Version6(), $contents['tests']);
    }


    /**
     * @throws SodiumException
     * @throws Exception
     */
    protected function genericTests(ProtocolInterface $protocol, array $tests): void
    {
        $fixedEncrypt = NonceFixer::buildUnitTestEncrypt($protocol)->bindTo(null, $protocol);
        $postQuantum = $protocol instanceof Version5 || $protocol instanceof Version6;
        foreach ($tests as $test) {
            // For v5/v6, authenticate actual footer bytes with and without an equality constraint.
            $expectedFooters = $postQuantum ? [$test['footer'] ?? '', null] : [$test['footer'] ?? ''];
            foreach ($expectedFooters as $footer) {
                try {
                    if (isset($test['public-key'])) {
                        $decoded = $protocol::verify(
                            $test['token'],
                            $this->cacheKey($protocol, $test['public-key'], true),
                            $footer,
                            $test['implicit-assertion'] ?? ''
                        );
                    } elseif (isset($test['key'])) {
                        $decoded = $protocol::decrypt(
                            $test['token'],
                            $this->cacheKey($protocol, $test['key']),
                            $footer,
                            $test['implicit-assertion'] ?? ''
                        );
                    } else {
                        $this->fail('Key not provided');
                    }
                } catch (Exception $ex) {
                    if ($test['expect-fail']) {
                        $this->assertTrue(true, $test['name'] . ': rejected as expected');
                        continue;
                    }
                    throw $ex;
                }
                $this->assertFalse($test['expect-fail'], 'This test was expected to fail: ' . $test['name']);
                $this->assertSame($test['payload'], $decoded, $test['name']);
            }
            if ($test['expect-fail']) {
                continue;
            }

            $this->assertInstanceOf(
                \stdClass::class,
                json_decode($test['payload'], false, 512, JSON_THROW_ON_ERROR),
                $test['name']
            );
            if (isset($test['key'])) {
                // Reproduce local tokens exactly using the supplied random token nonce.
                $encoded = $fixedEncrypt(
                    $test['payload'],
                    $this->cacheKey($protocol, $test['key']),
                    $test['footer'] ?? '',
                    $test['implicit-assertion'] ?? '',
                    Hex::decode($test['nonce'])
                );
                $this->assertSame($test['token'], $encoded, $test['name']);
            } elseif ($postQuantum && isset($test['secret-key'])) {
                $secret = AsymmetricSecretKey::newVersionKey(Hex::decode($test['secret-key']), $protocol);
                $this->assertSame(Hex::decode($test['public-key']), $secret->getPublicKey()->raw(), $test['name']);
                // Both deterministic and hedged ML-DSA are valid. Verify newly generated signatures.
                $signed = $protocol::sign($test['payload'], $secret, $test['footer'], $test['implicit-assertion']);
                $this->assertSame($test['payload'], $protocol::verify(
                    $signed,
                    $secret->getPublicKey(),
                    $test['footer'],
                    $test['implicit-assertion']
                ), $test['name']);
            }
        }
    }

    /**
     * Cache keys to save on memory.
     * @throws SodiumException
     * @throws Exception
     */
    protected function cacheKey(
        ProtocolInterface $protocol,
        string $hex,
        bool $public = false
    ): AsymmetricPublicKey|SymmetricKey {
        $lookup = Hex::encode(sodium_crypto_shorthash(
            ($public ? 'PUBLIC' : 'SECRET') . $protocol->header() . $hex,
            $this->cacheKey
        ));
        if (empty($this->keys[$lookup])) {
            $this->keys[$lookup] = $this->loadKey($protocol, $hex, $public);
        }
        return $this->keys[$lookup];
    }

    /**
     * @throws Exception
     */
    protected function loadKey(
        ProtocolInterface $protocol,
        string $key,
        bool $public = false
    ): AsymmetricPublicKey|SymmetricKey {
        if ($public) {
            return AsymmetricPublicKey::newVersionKey($key, $protocol);
        }
        return new SymmetricKey(Hex::decode($key), $protocol);
    }
}
