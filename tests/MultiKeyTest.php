<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Tests;

use Exception;
use ParagonIE\ConstantTime\{
    Base64UrlSafe,
    Binary
};
use ParagonIE\Paseto\{Builder,
    Exception\InvalidKeyException,
    Exception\PasetoException,
    JsonToken,
    Parser,
    ProtocolInterface,
    ProtocolCollection,
    KeyInterface,
    Purpose,
    ReceivingKey,
    ReceivingKeyRing,
    SendingKey,
    SendingKeyRing};
use ParagonIE\Paseto\Keys\base\{
    AsymmetricSecretKey,
    SymmetricKey
};
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TypeError;

/**
 * @covers Builder
 * @covers Parser
 * @covers ReceivingKeyRing
 * @covers SendingKeyRing
 */
class MultiKeyTest extends TestCase
{
    /** @var ProtocolInterface[] $versions */
    protected array $versions;

    public function setUp(): void
    {
        $this->versions = [new Version3, new Version4, new Version5, new Version6];
    }

    /**
     * @throws PasetoException
     * @throws InvalidKeyException
     * @throws Exception
     */
    protected function getReceivingKeyring(ProtocolInterface $v): array
    {
        $sk = AsymmetricSecretKey::generate($v);
        $rKeyring = (new ReceivingKeyRing())
            ->setVersion($v)
            ->addKey('gandalf0', SymmetricKey::generate($v))
            ->addKey('legolas1', $sk->getPublicKey());
        return [$sk, $rKeyring];
    }

    /**
     * @throws InvalidKeyException
     * @throws PasetoException
     */
    protected function getSendingKeyring(ProtocolInterface $v): SendingKeyRing
    {
        return (new SendingKeyRing())
            ->setVersion($v)
            ->addKey('gandalf0', SymmetricKey::generate($v))
            ->addKey('legolas1', AsymmetricSecretKey::generate($v));
    }

    /**
     * @throws PasetoException
     */
    public function testKeyRings(): void
    {
        foreach ($this->versions as $v) {
            $this->doReceivingTest($v);
            $this->doSendingTest($v);
        }
    }

    /**
     * @throws Exception
     */
    public function testDeriveReceivingKeyRingWithNumericStringIds(): void
    {
        $local = Version4::generateSymmetricKey();
        $signing = Version4::generateAsymmetricSecretKey();
        $sending = (new SendingKeyRing())
            ->addKey('0', $local)
            ->addKey('1', $signing);

        $receiving = $sending->deriveReceivingKeyRing();
        $this->assertSame($local, $receiving->fetchKey('0'));
        $this->assertSame($signing->getPublicKey()->raw(), $receiving->fetchKey('1')->raw());
    }

    public static function opacityCases(): array
    {
        $cases = [];
        foreach ([new Version3(), new Version4(), new Version5(), new Version6()] as $protocol) {
            foreach (['local', 'public'] as $purpose) {
                $cases[$protocol::header() . '.' . $purpose] = [$protocol, $purpose];
            }
        }
        return $cases;
    }

    /**
     * @throws Exception
     */
    #[DataProvider('opacityCases')]
    public function testOpaqueTokens(ProtocolInterface $protocol, string $purpose): void
    {
        $keyring = $this->getSendingKeyring($protocol);
        $keyId = $purpose === 'local' ? 'gandalf0' : 'legolas1';
        $keyring = (new SendingKeyRing())
            ->setVersion($protocol)
            ->addKey($keyId, $keyring->fetchKey($keyId));
        $receiving = $keyring->deriveReceivingKeyRing();
        $builder = $purpose === 'local'
            ? Builder::getLocalWithKeyRing($keyring, $protocol)
            : Builder::getPublicWithKeyRing($keyring, $protocol);
        $footer = ' { "kid" : "' . $keyId . '", "meta" : {"kid":"ignored"} } ';
        $builder->setSubject('opaque')
            ->setExpiration(new \DateTime('2039-01-01T00:00:00+00:00'))
            ->setImplicitAssertions(['tenant' => 'example'])
            ->setFooter($footer);
        $ordinary = $builder->toString();
        $this->assertFalse($builder->isOpaque());
        $this->assertStringStartsWith($protocol::header() . '.' . $purpose . '.', $ordinary);
        $opaqueBuilder = $builder->withOpaque();
        $this->assertTrue($opaqueBuilder->isOpaque());
        $this->assertFalse(
            $builder->isOpaque(),
            'Immutable configuration must leave the original builder unchanged.'
        );
        $opaque = $opaqueBuilder->toString();
        $this->assertCount(2, explode('.', $opaque));
        $this->assertSame(Base64UrlSafe::encodeUnpadded($footer), explode('.', $opaque)[1]);
        $this->assertSame($opaque, $opaqueBuilder->toString());

        $parser = new Parser(new ProtocolCollection($protocol), new Purpose($purpose), $receiving);
        $parser->setImplicitAssertions(['tenant' => 'example']);
        $this->assertFalse($parser->isOpaque());
        $parser->setOpaque();
        $this->assertSame('opaque', $parser->parse($opaque)->getSubject());
        $this->assertSame($footer, $parser->parse($opaque)->getFooter());
        $this->assertSame('opaque', $parser->parse($ordinary)->getSubject());
        $headerlessOrdinary = implode('.', array_slice(explode('.', $ordinary), 2));
        $this->assertSame($parser->parse($ordinary)->getClaims(), $parser->parse($headerlessOrdinary)->getClaims());
        $restored = $protocol::header() . '.' . $purpose . '.' . $opaque;
        $this->assertSame('opaque', $parser->parse($restored)->getSubject());

        $opaqueBuilder->setOpaque(false);
        $this->assertStringStartsWith($protocol::header() . '.' . $purpose . '.', $opaqueBuilder->toString());
        $parser->setOpaque(false);
        $this->expectException(PasetoException::class);
        $parser->parse($opaque);
    }

    /**
     * @throws Exception
     */
    public static function missingOpacityKeyrings(): array
    {
        return [
            'builder without key' => [new Builder()],
            'builder with standalone key' => [Builder::getLocal(Version6::generateSymmetricKey())],
            'parser without key' => [new Parser()],
            'parser with standalone key' => [Parser::getLocal(Version6::generateSymmetricKey())],
        ];
    }

    #[DataProvider('missingOpacityKeyrings')]
    public function testOpacityRequiresKeyring(Builder|Parser $instance): void
    {
        $this->expectException(InvalidKeyException::class);
        $instance->setOpaque();
    }

    public static function invalidOpaqueFooters(): array
    {
        return [
            'missing' => [''],
            'not JSON' => ['not-json'],
            'NUL-wrapped JSON' => ["\0{\"kid\":\"key\"}\0"],
            'vertical-tab-wrapped JSON' => ["\v{\"kid\":\"key\"}\v"],
            'array' => ['["key"]'],
            'missing key' => ['{}'],
            'nested key only' => ['{"meta":{"kid":"key"}}'],
            'empty key' => ['{"kid":""}'],
            'number' => ['{"kid":0}'],
            'boolean' => ['{"kid":true}'],
            'null' => ['{"kid":null}'],
            'object' => ['{"kid":{"id":"key"}}'],
            'unknown' => ['{"kid":"unknown"}'],
            'duplicate' => ['{"kid":"key","kid":"key"}'],
            'escaped duplicate' => ['{"kid":"key","\\u006bid":"key"}'],
        ];
    }

    /**
     * @throws Exception
     */
    #[DataProvider('invalidOpaqueFooters')]
    public function testOpaqueBuilderRejectsInvalidKeyIds(string $footer): void
    {
        $key = Version6::generateSymmetricKey();
        $ring = (new SendingKeyRing())->addKey('key', $key)->addKey('', $key);
        $builder = Builder::getLocalWithKeyRing($ring, new Version6())->setOpaque()->setFooter($footer);
        $this->expectException(PasetoException::class);
        $builder->toString();
    }

    /**
     * @throws Exception
     */
    #[DataProvider('invalidOpaqueFooters')]
    public function testOpaqueParserRejectsInvalidKeyIds(string $footer): void
    {
        $key = Version6::generateSymmetricKey();
        $ring = (new ReceivingKeyRing())->addKey('key', $key)->addKey('', $key);
        $parser = Parser::getLocalWithKeyRing($ring)->setOpaque();
        $token = Base64UrlSafe::encodeUnpadded(str_repeat("\0", 64)) . '.' . Base64UrlSafe::encodeUnpadded($footer);
        $this->expectException(PasetoException::class);
        $parser->parse($token);
    }

    /**
     * @throws Exception
     */
    public static function opacityKeyReplacement(): array
    {
        $key = Version6::generateSymmetricKey();
        return [
            'builder' => [Builder::getLocalWithKeyRing((new SendingKeyRing())->addKey('key', $key), new Version6())->setOpaque(), $key],
            'parser' => [Parser::getLocalWithKeyRing((new ReceivingKeyRing())->addKey('key', $key))->setOpaque(), $key],
        ];
    }

    #[DataProvider('opacityKeyReplacement')]
    public function testOpaqueInstanceRejectsStandaloneReplacement(
        Builder|Parser $instance,
        SymmetricKey $key
    ): void {
        $this->expectException(InvalidKeyException::class);
        $instance->setKey($key);
    }

    private function countingReceivingKeyring(): ReceivingKeyRing
    {
        return new class extends ReceivingKeyRing {
            public int $lookups = 0;

            #[\Override]
            public function fetchKey(string $keyId = ''): KeyInterface
            {
                ++$this->lookups;
                return parent::fetchKey($keyId);
            }
        };
    }

    public static function opaqueTamperingCases(): array
    {
        $cases = [];
        foreach (['local', 'public'] as $purpose) {
            foreach (['payload', 'known key ID', 'unknown key ID', 'implicit assertion', 'ordinary header', 'version restriction', 'purpose restriction'] as $change) {
                $cases["$purpose $change"] = [$purpose, $change];
            }
        }
        return $cases;
    }

    /**
     * @throws Exception
     */
    #[DataProvider('opaqueTamperingCases')]
    public function testOpaqueRejectionDoesNotRetryKeys(string $purpose, string $change): void
    {
        $primary = $purpose === 'local' ? Version6::generateSymmetricKey() : Version6::generateAsymmetricSecretKey();
        $secondary = $purpose === 'local' ? Version6::generateSymmetricKey() : Version6::generateAsymmetricSecretKey();
        $sending = (new SendingKeyRing())->addKey('primary', $primary)->addKey('secondary', $secondary);
        $receiving = $this->countingReceivingKeyring();
        $receiving->addKey('primary', $purpose === 'local' ? $primary : $primary->getPublicKey())
            ->addKey('secondary', $purpose === 'local' ? $secondary : $secondary->getPublicKey());
        $builder = $purpose === 'local'
            ? Builder::getLocalWithKeyRing($sending, new Version6())
            : Builder::getPublicWithKeyRing($sending, new Version6());
        $token = $builder->setFooterArray(['kid' => 'primary'])->setImplicitAssertions(['tenant' => 'example'])
            ->setSubject('opaque')->setOpaque()->toString();
        $parser = (new Parser(ProtocolCollection::default(), new Purpose($purpose), $receiving))
            ->setImplicitAssertions(['tenant' => 'example'])->setOpaque();
        $parts = explode('.', $token);
        switch ($change) {
            case 'payload':
                $body = Base64UrlSafe::decodeNoPadding($parts[0]);
                $body[0] = $body[0] ^ "\x01";
                $token = Base64UrlSafe::encodeUnpadded($body) . '.' . $parts[1];
                break;
            case 'known key ID':
                $token = $parts[0] . '.' . Base64UrlSafe::encodeUnpadded('{"kid":"secondary"}');
                break;
            case 'unknown key ID':
                $token = $parts[0] . '.' . Base64UrlSafe::encodeUnpadded('{"kid":"missing"}');
                break;
            case 'implicit assertion':
                $parser->setImplicitAssertions(['tenant' => 'other']);
                break;
            case 'ordinary header':
                $token = 'v5.' . $purpose . '.' . $token;
                break;
            case 'version restriction':
                $parser->setAllowedVersions(ProtocolCollection::v4());
                break;
            case 'purpose restriction':
                $parser->setPurpose(new Purpose($purpose === 'local' ? 'public' : 'local'));
                break;
        }
        $this->expectException(PasetoException::class);
        try {
            $parser->parse($token);
        } finally {
            $this->assertSame(
                1,
                $receiving->lookups,
                'Select exactly one key; do not retry after authentication or policy failures.'
            );
        }
    }

    public static function malformedOpaqueTokens(): array
    {
        return array_map(static fn(string $token): array => [$token], [
            '', 'AA', '.AA', 'AA.', 'AA.AA.extra', 'AA.AA.extra.extra',
            'AA=.AA', 'AB.AA', 'AA.AB', 'AA.**', "AA\n.AA",
        ]);
    }

    /**
     * @throws Exception
     */
    #[DataProvider('malformedOpaqueTokens')]
    public function testMalformedOpaqueTokenBeforeKeyLookup(string $token): void
    {
        $ring = $this->countingReceivingKeyring();
        $ring->addKey('key', Version6::generateSymmetricKey());
        $parser = Parser::getLocalWithKeyRing($ring)->setOpaque();
        $this->expectException(PasetoException::class);
        try {
            $parser->parse($token);
        } finally {
            $this->assertSame(0, $ring->lookups);
        }
    }

    public static function opaqueFooterLimits(): array
    {
        return [
            'length' => ['{"kid":"key","padding":"long"}', 'setMaxJsonLength', 16],
            'count' => ['{"kid":"key","extra":true}', 'setMaxClaimCount', 1],
            'depth' => ['{"kid":"key","extra":{"nested":{"again":true}}}', 'setMaxClaimDepth', 1],
        ];
    }

    /**
     * @throws Exception
     */
    #[DataProvider('opaqueFooterLimits')]
    public function testOpaqueFooterLimitsBeforeKeyLookup(string $footer, string $setter, int $limit): void
    {
        $ring = $this->countingReceivingKeyring();
        $ring->addKey('key', Version6::generateSymmetricKey());
        $parser = Parser::getLocalWithKeyRing($ring)->setOpaque();
        $parser->{$setter}($limit);
        $token = Base64UrlSafe::encodeUnpadded(str_repeat("\0", 64)) . '.' . Base64UrlSafe::encodeUnpadded($footer);
        $this->expectException(PasetoException::class);
        try {
            $parser->parse($token);
        } finally {
            $this->assertSame(0, $ring->lookups);
        }
    }

    /**
     * @throws Exception
     */
    public function testOpaqueBinaryFooterWithSingleKeyRing(): void
    {
        $key = Version6::generateSymmetricKey();
        $sending = (new SendingKeyRing())->addKey('0', $key);
        $receiving = (new ReceivingKeyRing())->addKey('0', $key);
        $footer = "\0kid=0\xff";
        $extractor = static function (string $given) use ($footer): string {
            if (!hash_equals($footer, $given)) {
                throw new InvalidKeyException('Invalid application footer.');
            }
            return '0';
        };
        $builder = Builder::getLocalWithKeyRing($sending, new Version6())->setKeyIdExtractor($extractor)
            ->setFooter($footer)->setSubject('binary footer')->setOpaque();
        $parser = Parser::getLocalWithKeyRing($receiving)->setKeyIdExtractor($extractor)->setOpaque();
        $opaque = $builder->toString();
        $this->assertSame('binary footer', $parser->parse($opaque)->getSubject());
        $this->assertSame($footer, $parser->parse($opaque)->getFooter());
        $ordinary = $builder->setOpaque(false)->toString();
        $this->assertSame('binary footer', $parser->parse($ordinary)->getSubject());
        $parser->setOpaque(false);
        $this->assertSame('binary footer', $parser->parse($ordinary)->getSubject());
    }

    public function testOpaqueFooterLengthBeforeCustomExtractor(): void
    {
        $key = Version6::generateSymmetricKey();
        $ring = (new ReceivingKeyRing())->addKey('key', $key);
        $called = false;
        $parser = Parser::getLocalWithKeyRing($ring)->setOpaque()->setMaxJsonLength(16)
            ->setKeyIdExtractor(static function (string $footer) use (&$called): string {
                $called = true;
                return 'key';
            });
        $token = Base64UrlSafe::encodeUnpadded(str_repeat("\0", 64)) .
            '.' . Base64UrlSafe::encodeUnpadded(str_repeat('x', 17));
        $this->expectException(PasetoException::class);
        try {
            $parser->parse($token);
        } finally {
            $this->assertFalse($called);
        }
    }

    /**
     * @throws Exception
     */
    public function testOpaqueBuilderInvalidatesCacheWhenReplacingKeyring(): void
    {
        $first = Version6::generateSymmetricKey();
        $second = Version6::generateSymmetricKey();
        $builder = Builder::getLocalWithKeyRing((new SendingKeyRing())->addKey('key', $first), new Version6())
            ->setFooterArray(['kid' => 'key'])->setSubject('rotated')->setOpaque();
        $oldToken = $builder->toString();
        $newToken = $builder->setKey((new SendingKeyRing())->addKey('key', $second))->toString();
        $oldParser = Parser::getLocalWithKeyRing((new ReceivingKeyRing())->addKey('key', $first))->setOpaque();
        $newParser = Parser::getLocalWithKeyRing((new ReceivingKeyRing())->addKey('key', $second))->setOpaque();
        $this->assertSame('rotated', $oldParser->parse($oldToken)->getSubject());
        $this->assertSame('rotated', $newParser->parse($newToken)->getSubject());
    }

    /**
     * @param ProtocolInterface $v
     * @throws PasetoException
     */
    protected function doReceivingTest(ProtocolInterface $v): void
    {
        /**
         * @var AsymmetricSecretKey $sk
         * @var ReceivingKeyRing $keyring
         */
        list($sk, $keyring) = $this->getReceivingKeyring($v);
        // Let's make sure we're not in a weird state
        if ($v::header() === Version4::header()) {
            $this->assertSame(SODIUM_CRYPTO_SIGN_SECRETKEYBYTES, strlen($sk->raw()), 'Incorrect secret key size');
        }

        // These need to pass the type checks
        $localKey = $keyring->fetchKey('gandalf0');
        $this->assertInstanceOf(SymmetricKey::class, $localKey);
        $localBuilder = Builder::getLocal($localKey);
        $publicBuilder = Builder::getPublic($sk);

        // Set some things
        $localBuilder->setSubject('foo');
        $publicBuilder->setSubject('foo');
        $localBuilder->setImplicitAssertions(['tenant' => 'example']);
        $publicBuilder->setImplicitAssertions(['tenant' => 'example']);
        $localBuilder->setFooterArray(['kid' => 'gandalf0']);
        $publicBuilder->setFooterArray(['kid' => 'legolas1']);

        // Build a token
        $localToken = $localBuilder->toString();
        $publicToken = $publicBuilder->toString();

        // Now let's set up a parser:
        $localParser = Parser::getLocalWithKeyring($keyring);
        $publicParser = Parser::getPublicWithKeyring($keyring);
        $localParser->setImplicitAssertions(['tenant' => 'example']);
        $publicParser->setImplicitAssertions(['tenant' => 'example']);

        // Do the tokens we built parse?
        $parseLocal  = $localParser->parse($localToken);
        $parsePublic = $publicParser->parse($publicToken);
        $this->assertInstanceOf(JsonToken::class, $parseLocal);
        $this->assertInstanceOf(JsonToken::class, $parsePublic);
        $this->assertSame('foo', $parseLocal->getSubject());
        $this->assertSame('foo', $parsePublic->getSubject());

        // Now let's get crafty:
        $fail = false;
        try {
            $localParser->parse($publicToken);
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted invalid token");

        $fail = false;
        try {
            $publicParser->parse($localToken);
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted invalid token");

        // Remember these? Let's swap their values:
        $localBuilder->setFooterArray(['kid' => 'legolas1']);
        $publicBuilder->setFooterArray(['kid' => 'gandalf0']);
        $badLocalToken = $localBuilder->toString();
        $badPublicToken = $publicBuilder->toString();

        // Now these should both fail because kid fetches the wrong key:
        $fail = false;
        try {
            $localParser->parse($badLocalToken);
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted token with invalid key ID");
        $fail = false;
        try {
            $publicParser->parse($badPublicToken);
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted token with invalid key ID");

        // Finally, let's set an invalid version (but correct purposE):
        $header = $v::header() === 'v1' ? 'v4' : 'v1';
        $badLocalToken = $header . Binary::safeSubstr($localToken, 2);
        $badPublicToken = $header . Binary::safeSubstr($publicToken, 2);

        $fail = false;
        try {
            $localParser->parse($badLocalToken);
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted invalid token version");

        $fail = false;
        try {
            $publicParser->parse($badPublicToken);
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted invalid token version");
    }

    /**
     * @param ProtocolInterface $v
     * @throws PasetoException
     */
    protected function doSendingTest(ProtocolInterface $v): void
    {
        $keyring = $this->getSendingKeyring($v);
        $localBuilder = Builder::getLocalWithKeyRing($keyring, $v);
        $publicBuilder = Builder::getPublicWithKeyRing($keyring, $v);
        $localBuilder->setSubject('foo');
        $publicBuilder->setSubject('foo');
        $localBuilder->setImplicitAssertions(['tenant' => 'example']);
        $publicBuilder->setImplicitAssertions(['tenant' => 'example']);

        $localBuilder->setFooterArray(['kid' => 'gandalf0']);
        $publicBuilder->setFooterArray(['kid' => 'legolas1']);

        // The absence of an exception being thrown is sufficient proof.
        $localToken = $localBuilder->toString();
        $publicToken = $publicBuilder->toString();

        // Now let's switch their Key IDs
        $localBuilder->setFooterArray(['kid' => 'legolas1']);
        $publicBuilder->setFooterArray(['kid' => 'gandalf0']);

        // Assert failure
        $fail = false;
        try {
            $localBuilder->toString();
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted an invalid key id");

        $fail = false;
        try {
            $publicBuilder->toString();
        } catch (PasetoException $ex) {
            $fail = true;
        }
        $this->assertTrue($fail, "Parser accepted an invalid key id");

        // Let's initialize a Parser with a congruent keyring
        $keyring2 = $keyring->deriveReceivingKeyRing();
        $localParser = Parser::getLocalWithKeyRing($keyring2);
        $publicParser = Parser::getPublicWithKeyRing($keyring2);
        $localParser->setImplicitAssertions(['tenant' => 'example']);
        $publicParser->setImplicitAssertions(['tenant' => 'example']);

        // Ensure the token we generated parses
        $parseLocal = $localParser->parse($localToken);
        $parsePublic = $publicParser->parse($publicToken);
        $this->assertInstanceOf(JsonToken::class, $parseLocal);
        $this->assertInstanceOf(JsonToken::class, $parsePublic);
        $this->assertSame('foo', $parseLocal->getSubject());
        $this->assertSame('foo', $parsePublic->getSubject());
    }

    /**
     * @return array[]
     * @throws Exception
     */
    public static function typeCheckData(): array
    {
        $v3_lk = Version3::generateSymmetricKey();
        $v3_sk = Version3::generateAsymmetricSecretKey();
        $v3_pk = $v3_sk->getPublicKey();
        $v4_lk = Version4::generateSymmetricKey();
        $v4_sk = Version4::generateAsymmetricSecretKey();
        $v4_pk = $v4_sk->getPublicKey();

        return [
            // Receiving keys, version 3
            [
                (new ReceivingKeyRing())->setVersion(new Version3()),
                $v3_lk,
                false
            ], [
                (new ReceivingKeyRing())->setVersion(new Version3()),
                $v3_sk,
                true
            ], [
                (new ReceivingKeyRing())->setVersion(new Version3()),
                $v3_pk,
                false
            ],

            // Receiving keys, version 4
            [
                (new ReceivingKeyRing())->setVersion(new Version4()),
                $v4_lk,
                false
            ], [
                (new ReceivingKeyRing())->setVersion(new Version4()),
                $v4_sk,
                true
            ], [
                (new ReceivingKeyRing())->setVersion(new Version4()),
                $v4_pk,
                false
            ],

            // Sending keys, version 3
            [
                (new SendingKeyRing())->setVersion(new Version3()),
                $v3_lk,
                false
            ], [
                (new SendingKeyRing())->setVersion(new Version3()),
                $v3_sk,
                false
            ], [
                (new SendingKeyRing())->setVersion(new Version3()),
                $v3_pk,
                true
            ],
            // Sending keys, version 4
            [
                (new SendingKeyRing())->setVersion(new Version4()),
                $v4_lk,
                false
            ], [
                (new SendingKeyRing())->setVersion(new Version4()),
                $v4_sk,
                false
            ], [
                (new SendingKeyRing())->setVersion(new Version4()),
                $v4_pk,
                true
            ],

            // Type confusion: Receiving, version 4, with v3 key
            [
                (new ReceivingKeyRing())->setVersion(new Version4()),
                $v3_lk,
                true
            ], [
                (new ReceivingKeyRing())->setVersion(new Version4()),
                $v3_sk,
                true
            ], [
                (new ReceivingKeyRing())->setVersion(new Version4()),
                $v3_pk,
                true
            ],
            // Type confusion: Receiving, version 3, with v4 key
            [
                (new ReceivingKeyRing())->setVersion(new Version3()),
                $v4_lk,
                true
            ], [
                (new ReceivingKeyRing())->setVersion(new Version3()),
                $v4_sk,
                true
            ], [
                (new ReceivingKeyRing())->setVersion(new Version3()),
                $v4_pk,
                true
            ],

            // Type confusion: Sending, version 4, with v3 key
            [
                (new SendingKeyRing())->setVersion(new Version4()),
                $v3_lk,
                true
            ], [
                (new SendingKeyRing())->setVersion(new Version4()),
                $v3_sk,
                true
            ], [
                (new SendingKeyRing())->setVersion(new Version4()),
                $v3_pk,
                true
            ],

            // Type confusion: Sending, version 3, with v4 key
            [
                (new SendingKeyRing())->setVersion(new Version3()),
                $v4_lk,
                true
            ], [
                (new SendingKeyRing())->setVersion(new Version3()),
                $v4_sk,
                true
            ], [
                (new SendingKeyRing())->setVersion(new Version3()),
                $v4_pk,
                true
            ],

            // Version 3 -- purpose checks -- receiving
            [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version3()),
                $v3_lk,
                false
            ], [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version3()),
                $v3_pk,
                true
            ], [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version3()),
                $v3_lk,
                true
            ], [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version3()),
                $v3_pk,
                false
            ],

            // Version 4 -- purpose checks -- receiving
            [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version4()),
                $v4_lk,
                false
            ], [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version4()),
                $v4_pk,
                true
            ], [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version4()),
                $v4_lk,
                true
            ], [
                (new ReceivingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version4()),
                $v4_pk,
                false
            ],

            // Version 3 -- purpose checks -- sending
            [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version3()),
                $v3_lk,
                false
            ], [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version3()),
                $v3_sk,
                true
            ], [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version3()),
                $v3_lk,
                true
            ], [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version3()),
                $v3_sk,
                false
            ],

            // Version 4 -- purpose checks -- sending
            [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version4()),
                $v4_lk,
                false
            ], [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::local())
                    ->setVersion(new Version4()),
                $v4_sk,
                true
            ], [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version4()),
                $v4_lk,
                true
            ], [
                (new SendingKeyRing())
                    ->setPurpose(Purpose::public())
                    ->setVersion(new Version4()),
                $v4_sk,
                false
            ]
        ];
    }

    /**
     * @param SendingKeyRing|ReceivingKeyRing $keyring
     * @param SendingKey|ReceivingKey $key
     * @param bool $expectFail
     *
     * @psalm-suppress PossiblyInvalidArgument
     * @throws PasetoException
     */
    #[DataProvider('typeCheckData')]
    public function testTypeChecks(
        SendingKeyRing|ReceivingKeyRing$keyring,
        SendingKey|ReceivingKey $key,
        bool $expectFail
    ): void {
        if ($expectFail) {
            $this->expectException(PasetoException::class);
        }
        try {
            $keyring->addKey('foo', $key);
            $received = $keyring->fetchKey('foo');
            $this->assertInstanceOf(get_class($key), $received);
        } catch (TypeError $ex) {
            throw new PasetoException('TypeError', 0, $ex);
        }
    }
}
