<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Tests;

use Exception;
use ParagonIE\ConstantTime\{
    Base64UrlSafe,
    Hex
};
use ParagonIE\Paseto\{
    Builder,
    JsonToken,
    Parser,
    ProtocolCollection,
    ProtocolInterface,
    Purpose
};
use ParagonIE\Paseto\Exception\{
    EncodingException,
    InvalidKeyException,
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
    RuleViolation,
    SecurityException
};
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricPublicKey,
    AsymmetricSecretKey,
    SymmetricKey
};
use ParagonIE\Paseto\Keys\Version4\{
    AsymmetricSecretKey as V4AsymmetricSecretKey,
    SymmetricKey as V4SymmetricKey
};
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};
use PHPUnit\Framework\Attributes\DataProvider;
use ParagonIE\Paseto\Rules\{
    FooterJSON,
    NotExpired
};
use PHPUnit\Framework\TestCase;
use TypeError;

/**
 * Class ParserTest
 * @package ParagonIE\Paseto\Tests
 */
class ParserTest extends TestCase
{
    public static function invalidClaims(): array
    {
        return [
            'empty plaintext' => [''],
            'unstructured text' => ["PASETO ☃\0message"],
            'null' => ['null'],
            'array' => ['[{"a":1}]'],
            'empty array' => ['[]'],
            'duplicate member' => ['{"a":1,"a":2}'],
            'nested escaped duplicate' => ['{"items":[{"a":1,"\u0061" :2}]}'],
        ];
    }

    #[DataProvider('invalidClaims')]
    public function testRejectsInvalidClaims(string $payload): void
    {
        $key = new SymmetricKey(str_repeat('K', 32), new Version6());
        $token = Version6::encrypt($payload, $key);
        $this->expectException(EncodingException::class);
        Parser::getLocal($key, ProtocolCollection::v6())->parse($token, true);
    }

    public function testClaimNamesAreScopedToTheirObject(): void
    {
        $key = new SymmetricKey(str_repeat('K', 32), new Version5());
        $claims = ['items' => [['a' => 1], ['a' => '}", {']], 'a' => "PASETO ☃\0message"];
        $payload = " \n" . json_encode($claims, JSON_THROW_ON_ERROR);
        $token = Version5::encrypt($payload, $key);
        $parsed = Parser::getLocal($key, ProtocolCollection::v5())->parse($token, true);
        $this->assertSame($claims, $parsed->getClaims());
    }

    public static function invalidExpirations(): array
    {
        return [
            [null],
            [true],
            [1234567890],
            [''],
            ['+100 years'],
            ['tomorrow'],
            ['2099-02-29T00:00:00Z'],
            ['2099-01-01T24:00:00Z'],
            ['2099-01-01T00:00:00+00:60'],
            ['2099-01-01T00:00:00+24:00'],
            ['2099-01-01T00:00:00'],
            ['2099-01-01T00:00:00Z +1 day'],
            ["2099-01-01T00:00:00Z\n"],
        ];
    }

    /**
     * @throws Exception
     */
    #[DataProvider('invalidExpirations')]
    public function testRejectsInvalidExpiration(mixed $expiration): void
    {
        $key = SymmetricKey::v6(str_repeat('K', 32));
        $token = Builder::getLocal($key)->set('exp', $expiration)->toString();
        $this->expectException(RuleViolation::class);
        Parser::getLocal($key, ProtocolCollection::v6())->parse($token);
    }

    /**
     * @throws Exception
     */
    public function testTypeSafety()
    {
        $keypair = sodium_crypto_sign_keypair();
        $publicKey = AsymmetricPublicKey::newVersionKey(sodium_crypto_sign_publickey($keypair), new Version4());

        // Let's encrypt a bad oken using the Ed25519 public key
        $badKey = new SymmetricKey(sodium_crypto_sign_publickey($keypair), new Version4());
        $badToken = Version4::encrypt('arbitrary test string', $badKey);

        try {
            new Parser(
                ProtocolCollection::v4(),
                Purpose::local(),
                $publicKey
            );
            $this->fail('Invalid key type was accepted by parser');
        } catch (PasetoException $ex) {
            $this->assertInstanceOf(InvalidKeyException::class, $ex);
        }

        // We have a v3.local parser, the token's version should be invalid:
        $parser = new Parser(
            ProtocolCollection::v3(),
            Purpose::local(),
            $badKey
        );
        try {
            $parser->parse($badToken);
            $this->fail('Invalid purpose was accepted by parser');
        } catch (PasetoException $ex) {
            $this->assertInstanceOf(InvalidVersionException::class, $ex);
        }

        // We have a V4.public parser, the token's purpose should be invalid:
        $parser = new Parser(
            ProtocolCollection::v4(),
            Purpose::public(),
            $publicKey
        );
        try {
            $parser->parse($badToken);
            $this->fail('Invalid purpose was accepted by parser');
        } catch (PasetoException $ex) {
            $this->assertInstanceOf(InvalidPurposeException::class, $ex);
        }
    }

    /**
     * @covers Parser::parse()
     *
     * @throws InvalidKeyException
     * @throws InvalidPurposeException
     * @throws PasetoException
     * @throws RuleViolation
     */
    public function testAuthToken(): void
    {
        $key = new SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY', new Version4());
        $V4key = new V4SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        // $nonce = crypto_generichash('Paragon Initiative Enterprises, LLC', '', 24);
        $nonce = Hex::decode('45742c976d684ff84ebdc0de59809a97cda2f64c84fda19b');

        $serialized = 'v4.local.3Atiz79AbVaUEEiOQfqn9TFl1quac0NDsvu_XAP5qb-8tVtXhgw-WUJJslrqnoTysNES5vl4JusgyU59TfaLKENLdfd0VXamZsnl9meNmMPxWbW4I2-dkgI3K5iINgakojSVZUOAlUfZT64S_VU-Tzm2-A8ObGh1_nwxV56gGWs7LkKUUg';
        $parser = (new Parser())
            ->setPurpose(Purpose::local())
            ->setKey($key);
        $V4parser = (new Parser())
            ->setPurpose(Purpose::local())
            ->setKey($V4key);

        $token = $parser->parse($serialized);
        $V4token = $V4parser->parse($serialized);

        $this->assertSame(
            '2039-01-01T00:00:00+00:00',
            $token->getExpiration()->format(\DateTime::ATOM),
            'Mismatched expiration date/time'
        );
        $this->assertSame(
            '2039-01-01T00:00:00+00:00',
            $V4token->getExpiration()->format(\DateTime::ATOM),
            'Mismatched expiration date/time'
        );
        $this->assertSame(
            'this is a signed message',
            $token->get('data'),
            'Custom claim not found'
        );

        $this->assertTrue($parser->validate($token));
        $this->assertTrue($parser->validate($V4token));
        $parser->addRule(new NotExpired(new \DateTime('2007-01-01T00:00:00')));
        $V4parser->addRule(new NotExpired(new \DateTime('2007-01-01T00:00:00')));
        $this->assertTrue($parser->validate($token));
        $this->assertTrue($V4parser->validate($token));

        $cloned = clone $parser;
        $cloned->addRule(new NotExpired(new \DateTime('2050-01-01T23:59:59')));
        $this->assertFalse($cloned->validate($token));

        try {
            $cloned->parse($serialized);
            $this->fail('Validation logic is being ignored.');
        } catch (PasetoException $ex) {
        }
        $parser->parse($serialized);

        $builder = (Builder::getLocal($key, new Version4(), $token));
        $V4builder = (Builder::getLocal($V4key, new Version4(), $V4token));
        // Switch to asymmetric-key crypto:
        $builder->setPurpose(Purpose::public())
                ->setKey(AsymmetricSecretKey::newVersionKey('YELLOW SUBMARINE, BLACK WIZARDRY', new Version4()), true);
        $V4builder->setPurpose(Purpose::public())
                ->setKey(new V4AsymmetricSecretKey('YELLOW SUBMARINE, BLACK WIZARDRY'), true);
        $this->assertSame(
            'v4.public.eyJleHAiOiIyMDM5LTAxLTAxVDAwOjAwOjAwKzAwOjAwIiwiZGF0YSI6InRoaXMgaXMgYSBzaWduZWQgbWVzc2FnZSJ9rw4iANpORWlZ0BGwQlDe_No2ATE_GDBr1kRh_PADJlm0Myrj7ZfdlDMna_7gxae4qaJBgOc3jotNuWzW-cHlAg',
            (string) $builder,
            'Switching to signing caused a different signature'
        );
        $this->assertSame(
            'v4.public.eyJleHAiOiIyMDM5LTAxLTAxVDAwOjAwOjAwKzAwOjAwIiwiZGF0YSI6InRoaXMgaXMgYSBzaWduZWQgbWVzc2FnZSJ9rw4iANpORWlZ0BGwQlDe_No2ATE_GDBr1kRh_PADJlm0Myrj7ZfdlDMna_7gxae4qaJBgOc3jotNuWzW-cHlAg',
            (string) $V4builder,
            'Switching to signing caused a different signature'
        );
    }

    /**
     * @param SymmetricKey $key
     * @param ProtocolInterface|null $v
     * @return string
     * @throws InvalidKeyException
     * @throws InvalidPurposeException
     * @throws PasetoException
     */
    protected function getDummyToken(SymmetricKey $key, ?ProtocolInterface $v = null): string
    {
        if (!$v) {
            $v = $key->getProtocol();
        }
        $builder = (new Builder())
            ->setVersion($v)
            ->setPurpose(Purpose::local())
            ->setKey($key)
            ->setClaims([
                'a' => 'b',
                'c' => 'd',
                'e' => [
                    'f' => 1,
                    'g' => [
                        'x' => 234
                    ],
                    'h' => 'ijk'
                ],
                'l' => json_encode(['pq' => 'rs'])
            ]);
        return $builder->toString();
    }

    /**
     * PHP treats the string "0" as empty, but it is a footer like any other.
     *
     * @throws PasetoException
     */
    public function testFooterZero(): void
    {
        foreach ([new Version3(), new Version4()] as $version) {
            $key = $version::generateSymmetricKey();
            $token = Builder::getLocal($key, $version)
                ->setNonExpiring(true)
                ->setClaims(['test' => 'foo'])
                ->setFooter('0')
                ->toString();

            $parsed = Parser::getLocal($key, new ProtocolCollection($version))
                ->setNonExpiring(true)
                ->parse($token);
            $this->assertSame('foo', $parsed->get('test'));
            $this->assertSame('0', $parsed->getFooter());

            try {
                $version::decrypt($version::encrypt('foo', $key), $key, '0');
                $this->fail('Missing footer was accepted');
            } catch (PasetoException $ex) {
                $this->assertSame('Invalid message footer', $ex->getMessage());
            }
        }
    }

    /**
     * @throws InvalidKeyException
     * @throws InvalidPurposeException
     * @throws InvalidVersionException
     * @throws PasetoException
     */
    public function testLimitedJsonClaimCount(): void
    {
        // Setup
        $V4key = new V4SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        $dummy = $this->getDummyToken($V4key);

        $parser = (new Parser())
            ->setAllowedVersions(ProtocolCollection::V4())
            ->setPurpose(Purpose::local())
            ->setKey($V4key)
            ->setMaxClaimCount(16);

        // OK
        $this->assertInstanceOf(JsonToken::class, $parser->parse($dummy));

        $this->expectException(EncodingException::class);
        $parser->setMaxClaimCount(2)->parse($dummy);
    }

    /**
     * @throws InvalidKeyException
     * @throws InvalidPurposeException
     * @throws InvalidVersionException
     * @throws PasetoException
     */
    public function testLimitedJsonClaimDepth(): void
    {
        // Setup
        $V4key = new V4SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        $dummy = $this->getDummyToken($V4key);

        $parser = (new Parser())
            ->setAllowedVersions(ProtocolCollection::V4())
            ->setPurpose(Purpose::local())
            ->setKey($V4key)
            ->setMaxClaimDepth(16);

        // OK
        $this->assertInstanceOf(JsonToken::class, $parser->parse($dummy));

        $this->expectException(EncodingException::class);
        $parser->setMaxClaimDepth(3)->parse($dummy);
    }

    /**
     * @throws InvalidKeyException
     * @throws InvalidPurposeException
     * @throws InvalidVersionException
     * @throws PasetoException
     */
    public function testLimitedJsonLength(): void
    {
        // Setup
        $V4key = new V4SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        $dummy = $this->getDummyToken($V4key);

        $parser = (new Parser())
            ->setAllowedVersions(ProtocolCollection::V4())
            ->setPurpose(Purpose::local())
            ->setKey($V4key)
            ->setMaxJsonLength(8192);

        // OK
        $this->assertInstanceOf(JsonToken::class, $parser->parse($dummy));

        $this->expectException(EncodingException::class);
        $parser->setMaxJsonLength(16)->parse($dummy);
    }

    /**
     * @throws InvalidPurposeException
     * @throws PasetoException
     * @throws SecurityException
     */
    public function testExtractFooter(): void
    {
        $footers = [
            [
                'token' => 'v4.local.BEsKs5AolRYDb_O-bO-lwHWUextpShFSvu6cB-KuR4wR9uDMjd45cPiOF0zxb7rrtOB5tRcS7dWsFwY4ONEuL5sWeunqHC9jxU0',
                'footer' => ''
            ],
            [
                'token' => 'v4.local.FGVEQLywggpvH0AzKtLXz0QRmGYuC6yvl05z9GIX0cnol6UK94cfV77AXnShlUcNgpDR12FrQiurS8jxBRmvoIKmeMWC5wY9Y6w.Q3VvbiBBbHBpbnVz',
                'footer' => 'Cuon Alpinus'
            ],
            [
                'token' => 'v4.local.lClhzVOuseCWYep44qbA8rmXry66lUupyENijX37_I_z34EiOlfyuwqIIhOjF-e9m2J-Qs17Gs-BpjpLlh3zf-J37n7YGHqMBV6G5xD2aeIKpck6rhfwHpGF38L7ryYuzuUeqmPg8XozSfU4PuPp9o8.UGFyYWdvbiBJbml0aWF0aXZlIEVudGVycHJpc2Vz',
                'footer' => 'Paragon Initiative Enterprises'
            ]
        ];
        foreach ($footers as $f) {
            $this->assertSame(
                $f['footer'],
                Parser::extractFooter($f['token'])
            );
        }
    }

    /**
     * @throws InvalidKeyException
     * @throws InvalidPurposeException
     * @throws InvalidVersionException
     * @throws PasetoException
     * @throws Exception
     */
    public function testFooterJSON(): void
    {
        $expires = (new \DateTime('NOW'))
            ->add(new \DateInterval('P01D'));
        $key = SymmetricKey::generate(new Version4());
        $builder = (new Builder())
            ->setKey($key)
            ->setPurpose(Purpose::local())
            ->setVersion(new Version4())
            ->setExpiration($expires)
            ->setFooterArray(['a' => 1]);

        $parser = (new Parser(ProtocolCollection::v4(), Purpose::local(), $key))
            ->addRule(new FooterJSON(2, 4096, 4));

        // This should be OK:
        $in = $builder->toString();
        $this->assertInstanceOf(JsonToken::class, $parser->parse($in));

        $builder->setFooterArray(['a' => 1, 'b' => 2, 'c' => 3, 'd' => 4, 'e' => 5]);
        $in = $builder->toString();
        try {
            $parser->parse($in);
            $this->fail('Failed to catch rule violation: too many keys');
        } catch (RuleViolation $ex) {
            $this->assertStringContainsString('Footer has too many keys', $ex->getMessage());
        }

        $builder->setFooterArray(['a' => ['b' => 2]]);
        $in = $builder->toString();
        try {
            $parser->parse($in);
            $this->fail('Failed to catch rule violation: too many keys');
        } catch (RuleViolation $ex) {
            $this->assertStringContainsString('Maximum stack depth exceeded', $ex->getMessage());
        }

        $parser = (new Parser(ProtocolCollection::v4(), Purpose::local(), $key))
            ->addRule(new FooterJSON(2, 8192, 128));

        $junk = [];
        for ($i = 0; $i < 257; ++$i) {
            $junk['a' . $i] = 0;
        }
        $builder->setFooterArray($junk);
        $in = $builder->toString();
        try {
            $parser->parse($in);
            $this->fail('Failed to catch rule violation: too many keys');
        } catch (RuleViolation $ex) {
            $this->assertStringContainsString('Footer has too many keys', $ex->getMessage());
        }
        $parser = (new Parser(ProtocolCollection::v4(), Purpose::local(), $key))
            ->addRule(new FooterJSON(2, 1024, 128));

        $junk = [];
        for ($i = 0; $i < 257; ++$i) {
            $junk['a' . $i] = 0;
        }
        $builder->setFooterArray($junk);
        $in = $builder->toString();
        try {
            $parser->parse($in);
            $this->fail('Failed to catch rule violation: too long');
        } catch (RuleViolation $ex) {
            $this->assertStringContainsString('Footer is too long', $ex->getMessage());
        }
    }

    /**
     * @throws PasetoException
     * @throws Exception
     * @throws TypeError
     */
    public function testTokenSignVerify(): void
    {
        $secretKey = AsymmetricSecretKey::newVersionKey('YELLOW SUBMARINE, BLACK WIZARDRY', new Version4());
        $publicKey = $secretKey->getPublicKey();
        $parser = new Parser(ProtocolCollection::default(), Purpose::public(), $publicKey);
        $tainted = 'v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAzOS0wMS0wMVQwMDowMDowMCswMDowMCJ9_LCndxFrGmFDZbUAgixuWRPZv7J67DA6AT69KfJU2APR8J-APE1RxlKrdFyumd2h_GjcU4tdNgHlgZpuKf3BCQ';

        $token = $parser->parse($tainted);
        $this->assertInstanceOf(JsonToken::class, $token);
    }

    public static function malformedTokens(): array
    {
        $cases = [];
        foreach ([new Version5(), new Version6()] as $protocol) {
            $symmetric = $protocol::generateSymmetricKey();
            $public = $protocol::generateAsymmetricSecretKey()->getPublicKey();
            foreach (['local', 'public'] as $purpose) {
                $minimum = $purpose === 'local' ? 32 + $protocol::MAC_SIZE : $protocol::SIGNATURE_SIZE;
                $payloads = ['', '.', 'AA.', 'AA.AA.extra', 'AA=', 'A+', 'A/', 'A', 'AB', 'AA.AB', 'AA.=', "AA.\n",
                    Base64UrlSafe::encodeUnpadded(str_repeat("\0", $minimum - 1))];
                foreach ($payloads as $index => $payload) {
                    $cases[$protocol::header() . " $purpose $index"] = [
                        $protocol,
                        $purpose,
                        $purpose === 'local' ? $symmetric : $public,
                        $protocol::header() . '.' . $purpose . '.' . $payload,
                    ];
                }
            }
        }
        return $cases;
    }

    #[DataProvider('malformedTokens')]
    public function testRejectMalformedToken(
        Version5|Version6 $protocol,
        string $purpose,
        AsymmetricPublicKey|SymmetricKey $key,
        string $token
    ): void {
        $this->expectException(PasetoException::class);
        if ($purpose === 'local') {
            $protocol::decrypt($token, $key);
        } else {
            $protocol::verify($token, $key);
        }
    }

    public static function badBase64Tokens(): array
    {
        return [
            'invalid character in payload' => ['v4.local.!!!!'],
            'padding in payload' => ['v4.local.AAA='],
            'impossible payload length' => ['v4.local.A'],
            'invalid character in public payload' => ['v4.public.@@@@'],
            'invalid character in footer' => ['v4.local.AAAAAAAA.!!'],
            'padding in footer' => ['v4.local.AAAAAAAA.AAAA='],
        ];
    }

    #[DataProvider('badBase64Tokens')]
    public function testMalformedBase64IsPasetoException(string $tainted): void
    {
        $local = new Parser(ProtocolCollection::v4(), Purpose::local(), Version4::generateSymmetricKey());
        $public = new Parser(
            ProtocolCollection::v4(),
            Purpose::public(),
            Version4::generateAsymmetricSecretKey()->getPublicKey()
        );
        foreach ([$local, $public] as $parser) {
            try {
                $parser->parse($tainted);
                $this->fail('Expected a PasetoException');
            } catch (PasetoException $ex) {
                $this->assertInstanceOf(PasetoException::class, $ex);
            }
        }
    }
}
