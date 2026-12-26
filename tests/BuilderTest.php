<?php
declare(strict_types=1);
namespace ParagonIE\Paseto\Tests;

use DateTimeImmutable;
use ParagonIE\Paseto\{
    Builder,
    JsonToken,
    Parser,
    ProtocolCollection
};
use Exception;
use ParagonIE\Paseto\Exception\{
    InvalidVersionException,
    PasetoException,
    RuleViolation
};
use ParagonIE\Paseto\Keys\Base\SymmetricKey;
use ParagonIE\Paseto\Protocol\Version3;
use ParagonIE\Paseto\Protocol\Version6;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class BuilderTest extends TestCase
{
    private Builder $builder;
    private Parser $parser;

    /**
     * @throws Exception
     */
    protected function setUp(): void
    {
        $key = SymmetricKey::v6(str_repeat('K', 32));
        $this->builder = Builder::getLocal($key)->setSubject('alice');
        $this->parser = Parser::getLocal($key, ProtocolCollection::v6());
    }

    public static function registeredClaims(): array
    {
        $future = new DateTimeImmutable('+1 day');
        $past = new DateTimeImmutable('-1 day');
        return [
            'sub' => ['Subject', 'sub', 'bob'],
            'aud' => ['Audience', 'aud', 'example.com'],
            'iss' => ['Issuer', 'iss', 'issuer'],
            'jti' => ['Jti', 'jti', '123'],
            'exp' => ['Expiration', 'exp', $future],
            'iat' => ['IssuedAt', 'iat', $past],
            'nbf' => ['NotBefore', 'nbf', $past],
        ];
    }

    /**
     * @throws Exception
     */
    #[DataProvider('registeredClaims')]
    public function testClaimChangesAfterSerialization(
        string $name,
        string $claim,
        string|DateTimeImmutable $value
    ): void {
        $original = $this->builder->toString();
        $expected = is_string($value)
            ? $value
            : $value->format(DATE_ATOM);

        $copy = $this->builder->{'with' . $name}($value);
        $this->assertSame($expected, $this->parser->parse($copy->toString())->get($claim));
        $this->assertSame($original, $this->builder->toString());
        $this->assertSame('alice', $this->builder->get('sub'));

        $this->builder->{'set' . $name}($value);
        $this->assertSame($expected, $this->parser->parse($this->builder->toString())->get($claim));
    }

    /**
     * @throws Exception
     */
    public function testSignedTokenReflectsCustomClaimChanges(): void
    {
        $key = Version6::generateAsymmetricSecretKey();
        $builder = Builder::getPublic($key)->set('role', 'viewer');
        $parser = Parser::getPublic($key->getPublicKey(), ProtocolCollection::v6());
        $original = $builder->toString();
        $builder->set('role', 'editor');
        $this->assertSame('viewer', $parser->parse($original)->get('role'));
        $this->assertSame('editor', $parser->parse($builder->toString())->get('role'));
    }

    /**
     * @throws Exception
     */
    public function testCloneSerializesIndependently(): void
    {
        $original = $this->builder->toString();
        $copy = clone $this->builder;
        $serialized = $copy->toString();
        $this->assertNotSame($original, $serialized);
        $this->assertSame('alice', $this->parser->parse($serialized)->getSubject());
        $this->assertSame($serialized, $copy->toString());
        $this->assertSame($original, $this->builder->toString());
    }

    /**
     * @throws Exception
     */
    public function testExpiredCopyIsRejected(): void
    {
        $this->builder->toString();
        $copy = $this->builder->withExpiration(new DateTimeImmutable('-1 day'));
        $this->expectException(RuleViolation::class);
        $this->expectExceptionMessage('This token has expired.');
        $this->parser->parse($copy->toString());
    }

    /**
     * @throws Exception
     */
    public function testImplicitAssertionsAfterSerialization(): void
    {
        $original = $this->builder->toString();
        $assertions = ['tenant' => 'example'];
        $bound = $this->builder->withImplicitAssertions($assertions)->toString();
        $this->assertSame($original, $this->builder->toString());

        $parser = (clone $this->parser)->setImplicitAssertions($assertions);
        $this->assertSame('alice', $parser->parse($bound)->getSubject());
        $this->builder->setImplicitAssertions($assertions);
        $this->assertSame('alice', $parser->parse($this->builder->toString())->getSubject());
        $this->builder->setImplicitAssertions([]);
        $this->assertSame('alice', $this->parser->parse($this->builder->toString())->getSubject());

        $this->expectException(PasetoException::class);
        $this->parser->parse($bound);
    }

    /**
     * @throws Exception
     */
    public function testNonExpiringAfterSerialization(): void
    {
        $this->assertTrue($this->parser->parse($this->builder->toString())->has('exp'));
        $this->builder->setNonExpiring(true);
        $this->assertFalse(
            $this->parser->parse($this->builder->toString(), true)
                ->has('exp')
        );
        $this->builder->setNonExpiring(false);
        $this->assertTrue($this->parser->parse($this->builder->toString())->has('exp'));
    }

    /**
     * @throws Exception
     */
    public function testVersionChangeRechecksKey(): void
    {
        $this->builder->toString();
        $this->expectException(InvalidVersionException::class);
        $this->builder->setVersion(new Version3())->toString();
    }

    /**
     * @throws Exception
     */
    public function testReplacingAndEditingJsonTokenAfterSerialization(): void
    {
        $original = $this->builder->toString();
        $token = (new JsonToken())->setSubject('bob');
        $copy = $this->builder->withJsonToken($token);
        $this->assertSame('bob', $this->parser->parse($copy->toString())->getSubject());
        $this->assertSame($original, $this->builder->toString());

        $this->builder->setJsonToken($token);
        $this->assertSame('bob', $this->parser->parse($this->builder->toString())->getSubject());
        $token->setSubject('carol');
        $this->assertSame('carol', $this->parser->parse($this->builder->toString())->getSubject());
        $this->builder->getJsonToken()->setFooter('updated');
        $this->assertSame('updated', $this->parser->parse($this->builder->toString())->getFooter());
    }
}
