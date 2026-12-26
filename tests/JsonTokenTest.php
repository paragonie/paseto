<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Tests;

use DateTimeImmutable;
use Exception;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\Paseto\Protocol\Version6;
use ParagonIE\Paseto\{
    Builder,
    Exception\EncodingException,
    Exception\PasetoException,
    JsonToken,
    Purpose,
    ValidationRuleInterface
};
use ParagonIE\Paseto\Keys\{
    Base\AsymmetricSecretKey,
    Base\SymmetricKey
};
use ParagonIE\Paseto\Rules\{
    ForAudience,
    IdentifiedBy,
    IssuedBy,
    Subject,
    ValidAt
};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Class JsonTokenTest
 * @package ParagonIE\Paseto\Tests
 */
class JsonTokenTest extends TestCase
{
    /**
     * @covers Builder::getToken()
     * @throws PasetoException
     * @throws Exception
     * @throws \ParagonIE\Paseto\Exception\InvalidKeyException
     * @throws \ParagonIE\Paseto\Exception\InvalidPurposeException
     * @throws \TypeError
     */
    public function testAuthDeterminism()
    {
        $key = new SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        $nonce = Hex::decode('45742c976d684ff84ebdc0de59809a97cda2f64c84fda19b0000000000000000');
        $builder = (new Builder())
            ->setPurpose(Purpose::local())
            ->setKey($key)
            ->set('data', 'this is a signed message')
            ->setExpiration(new \DateTime('2039-01-01T00:00:00+00:00'));

        NonceFixer::buildSetExplicitNonce()->bindTo($builder, $builder)($nonce);

        $this->assertSame(
            'v6.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbAAAAAAAAAAARyqkyPcK-SjkgYoaNNjwxqu0CkSKQ9xTOLlN1WGavd8LVN1DZ3VFAUvEmvpJ2bvPCmnruhc-7AhQEIOwhkMnp1jy9TJ447noAt-i0SGTzxtD6xrguHDXVFl652oA7Kh2tYA8Ilg',
            (string) $builder,
            'Auth, no footer'
        );
        $footer = (string) \json_encode(['key-id' => 'gandalf0']);
        $this->assertSame(
            'v6.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbAAAAAAAAAAARyqkyPcK-SjkgYoaNNjwxqu0CkSKQ9xTOLlN1WGavd8LVN1DZ3VFAUvEmvpJ2bvPCmnruhc-7AhQEIOwhkMnp1jy9TJ7fzsqdoF0oMyGieZ6-x6GdqYmYFOsBqltPGNzEY997OQ.eyJrZXktaWQiOiJnYW5kYWxmMCJ9',
            (string) $builder->setFooter($footer),
            'Auth, footer'
        );
        $this->assertSame(
            'v6.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbAAAAAAAAAAARyqkyPcK-SjkgYoaNNjwxqu0CkSKQ9xTOLlN1WGavd8LVN1DZ3VFAUvEmvpJ2bvPCmnruhc-7AhQEIOwhkMnp1jy9TJ447noAt-i0SGTzxtD6xrguHDXVFl652oA7Kh2tYA8Ilg',
            (string) $builder->setFooter(''),
            'Auth, removed footer'
        );

        // ML-DSA signatures are hedged, so verify them rather than comparing fixed signatures.
        $secretKey = AsymmetricSecretKey::newVersionKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        $this->assertInstanceOf(Version6::class, $secretKey->getProtocol());
        $builder->setPurpose(Purpose::public())->setKey($secretKey, true);
        $publicKey = $secretKey->getPublicKey();
        $expected = '{"data":"this is a signed message","exp":"2039-01-01T00:00:00+00:00"}';
        foreach (['', $footer, ''] as $expectedFooter) {
            $signed = $builder->setFooter($expectedFooter)->toString();
            $this->assertStringStartsWith('v6.public.', $signed);
            $this->assertSame($expected, Version6::verify($signed, $publicKey, $expectedFooter));
            $this->assertSame($signed, $builder->toString(), 'Builder caches the signed token.');
        }
    }

    /**
     * @covers JsonToken::with()
     * @throws PasetoException
     */
    public function testWith()
    {
        $key = new SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        $nonce = Hex::decode('45742c976d684ff84ebdc0de59809a97cda2f64c84fda19b0000000000000000');
        $footerArray = ['key-id' => 'gandalf0'];

        $builder = (new Builder())
            ->setPurpose(Purpose::local())
            ->setKey($key)
            ->set('data', 'this is a signed message')
            ->setExpiration(new \DateTime('2039-01-01T00:00:00+00:00'))
            ->setFooterArray($footerArray);

        NonceFixer::buildSetExplicitNonce()->bindTo($builder, $builder)($nonce);

        $first = (string) $builder;
        $alt = $builder->with('data', 'this is a different message');
        $second = (string) $alt;
        $third = (string) $builder;

        $this->assertSame($first, $third);
        $this->assertNotSame($first, $second);
        $this->assertNotSame($second, $third);

        $mutated = $builder->withAudience('example.com');
        $mutateTwo = $mutated->withAudience('example.org');

        $this->assertNotSame(
            $mutated->getJsonToken()->getAudience(),
            $mutateTwo->getJsonToken()->getAudience()
        );
    }

    public static function invalidRegisteredClaims(): array
    {
        return [
            'audience array' => ['aud', 'getAudience', ['x'], new ForAudience('Array')],
            'issuer boolean' => ['iss', 'getIssuer', true, new IssuedBy('1')],
            'subject integer' => ['sub', 'getSubject', 123, new Subject('123')],
            'identifier null' => ['jti', 'getJti', null, new IdentifiedBy('')],
            'relative issued at' => ['iat', 'getIssuedAt', 'yesterday', new ValidAt()],
            'relative not before' => ['nbf', 'getNotBefore', '-1 hour', new ValidAt()],
        ];
    }

    #[DataProvider('invalidRegisteredClaims')]
    public function testInvalidRegisteredClaims(
        string $claim,
        string $getter,
        mixed $value,
        ValidationRuleInterface $rule
    ): void {
        $token = (new JsonToken())
            ->setIssuedAt(new DateTimeImmutable('-1 day'))
            ->setNotBefore(new DateTimeImmutable('-1 day'))
            ->setExpiration(new DateTimeImmutable('+1 day'))
            ->set($claim, $value);

        $this->assertFalse($rule->isValid($token));
        $this->expectException(EncodingException::class);
        $token->$getter();
    }

    /**
     * @throws Exception
     */
    public function testNestedListClaimsStayArrays(): void
    {
        $key = SymmetricKey::generate(new Version6());
        $encode = static function (array $claims) use ($key): string {
            $token = (new Builder())
                ->setVersion(new Version6())
                ->setPurpose(Purpose::local())
                ->setKey($key)
                ->setNonExpiring(true)
                ->setClaims($claims)
                ->toString();
            return Version6::decrypt($token, $key);
        };

        $this->assertSame('{}', $encode([]));
        $this->assertSame(
            '{"subs":["a","b"],"nested":{"list":[[1],[]],"map":{"k":"v"}}}',
            $encode(['subs' => ['a', 'b'], 'nested' => ['list' => [[1], []], 'map' => ['k' => 'v']]])
        );
        $this->assertSame('{"0":"a","1":"b"}', $encode(['a', 'b']));
    }

    /**
     * @throws PasetoException
     */
    public function testAbsoluteDateClaims(): void
    {
        $token = (new JsonToken())->setClaims([
            'exp' => '2032-02-29T12:34:56Z',
            'iat' => '2032-02-29T12:34:56.123456789+05:30',
            'nbf' => '2032-02-29T12:34:56.5-07:00',
        ]);
        $this->assertSame('2032-02-29T12:34:56+00:00', $token->getExpiration()->format(DATE_ATOM));
        $this->assertSame('12:34:56.123456+05:30', $token->getIssuedAt()->format('H:i:s.uP'));
        $this->assertSame('12:34:56.500000-07:00', $token->getNotBefore()->format('H:i:s.uP'));
    }

    /**
     * @throws PasetoException
     */
    public function testSetClaims()
    {
        $token = new JsonToken();

        $token->setExpiration(new \DateTime());
        $token->setClaims([
            'test' => 'foo'
        ]);

        $this->assertInstanceOf(
            \DateTime::class,
            $token->getExpiration()
        );
        $this->assertSame('foo', $token->get('test'));
    }

    /**
     * @throws PasetoException
     */
    public function testAuthTokenCustomFooter(): void
    {
        $key = new SymmetricKey('YELLOW SUBMARINE, BLACK WIZARDRY');
        $nonce = Hex::decode('45742c976d684ff84ebdc0de59809a97cda2f64c84fda19b0000000000000000');
        $footerArray = ['key-id' => 'gandalf0'];
        $builder = (new Builder())
            ->setPurpose(Purpose::local())
            ->setKey($key)
            ->set('data', 'this is a signed message')
            ->setExpiration(new \DateTime('2039-01-01T00:00:00+00:00'))
            ->setFooterArray($footerArray);

        NonceFixer::buildSetExplicitNonce()->bindTo($builder, $builder)($nonce);

        $this->assertSame(
            'v6.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbAAAAAAAAAAARyqkyPcK-SjkgYoaNNjwxqu0CkSKQ9xTOLlN1WGavd8LVN1DZ3VFAUvEmvpJ2bvPCmnruhc-7AhQEIOwhkMnp1jy9TJ7fzsqdoF0oMyGieZ6-x6GdqYmYFOsBqltPGNzEY997OQ.eyJrZXktaWQiOiJnYW5kYWxmMCJ9',
            (string) $builder,
            'Auth, footer'
        );
        $this->assertSame(
            $footerArray,
            $builder->getFooterArray()
        );
    }
}
