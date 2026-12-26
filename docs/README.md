# PASETO (PHP) Documentation

If you're not already familiar with PASETO, you can learn more about its features
[here](Features.md). If you were using an older version of PASETO, the
[migration guide](Migration.md) is worth a read.

Most of the supporting documentation has been moved to the
[PASETO specification](https://github.com/paseto-standard/paseto-spec) repository.

## How to use the PHP library

You can install this library with `composer require paragonie/paseto`. We'll assume you've already loaded 
`vendor/autoload.php` in the examples below.

The first thing you should know about this library is that we wrap cryptographic keys in objects for type safety. 
Let's generate some keys for PASETO v6.

```php
<?php
use ParagonIE\Paseto\Protocol\Version6;

$privateKey = Version6::generateAsymmetricSecretKey();
$publicKey = $privateKey->getPublicKey();
$sharedKey = Version6::generateSymmetricKey();
```

You'd use `$privateKey` to sign a `v6.public` token and `$publicKey` to verify it. If you accidentally pass `$sharedKey`
to `Version6::sign()`, you'll get a `TypeError`. That key is for `v6.local`.

You can get the raw key material by calling `$key->raw()`.

## Storing asymmetric keys

If you need to store your keys on your server, you can Base64url-encode them. You'll still need to keep the private key 
secret.

When you decode the keys, make sure you use the classes for the same version of PASETO you used to generate them. In our
case, that's v6.

```php
<?php
use ParagonIE\Paseto\Keys\Version6\{AsymmetricPublicKey, AsymmetricSecretKey};

$privateKey = AsymmetricSecretKey::generate();
$publicKey = $privateKey->getPublicKey();

$privateKeyEncoded = $privateKey->encode();
$publicKeyEncoded = $publicKey->encode();

$privateKeyDecoded = AsymmetricSecretKey::fromEncodedString($privateKeyEncoded);
$publicKeyDecoded = AsymmetricPublicKey::fromEncodedString($publicKeyEncoded);
```

Use Base64url for v5 and v6 keys. If you're working with v4 keys, you can also export and import them as PEM.

```php
<?php
use ParagonIE\Paseto\Keys\Version4\{AsymmetricPublicKey, AsymmetricSecretKey};

$privateKey = AsymmetricSecretKey::generate();
$publicKey = $privateKey->getPublicKey();

$privateKeyEncoded = $privateKey->encodePem();
$publicKeyEncoded = $publicKey->encodePem();

$privateKeyDecoded = AsymmetricSecretKey::importPem($privateKeyEncoded);
$publicKeyDecoded = AsymmetricPublicKey::importPem($publicKeyEncoded);
```

## Building and Verifying Pasetos

Let's build a `v6.local` token that expires tomorrow. `Builder::getLocal()` infers the version from the key.

```php
<?php
use ParagonIE\Paseto\Builder;
use ParagonIE\Paseto\Protocol\Version6;

$sharedKey = Version6::generateSymmetricKey();
$token = Builder::getLocal($sharedKey)
    ->setIssuer('example.com')
    ->setIssuedAt()
    ->setNotBefore()
    ->setExpiration(new DateTimeImmutable('+1 day'))
    ->setClaims([
        'example' => 'Hello world',
        'security' => 'Now as easy as PIE'
    ])
    ->toString();
```

Repeated calls to `toString()` on an unchanged builder return the same token.
Calling any setter (e.g., `setSubject('bob')`) updates the builder.

Immutable interfaces: Use `withSubject('bob')` to issue a token for Bob while keeping the original builder and its
cached token intact.

### Decoding tokens

Use `ProtocolCollection::v6()` to restrict the parser to v6 tokens.

We'll use the same `$sharedKey` and `$token` from above, and check that the token is valid now and was issued by 
`example.com`.

```php
<?php
use ParagonIE\Paseto\Exception\PasetoException;
use ParagonIE\Paseto\{Parser, ProtocolCollection};
use ParagonIE\Paseto\Rules\{IssuedBy, ValidAt};

$parser = Parser::getLocal($sharedKey, ProtocolCollection::v6())
    ->addRule(new ValidAt())
    ->addRule(new IssuedBy('example.com'));

try {
    $claims = $parser->parse($token);
} catch (PasetoException $ex) {
    // Reject the token.
    return;
}

echo $claims->get('example'); // Hello world
```

By default, the parser checks `exp`. Add `ValidAt` to check `iat` and `nbf` as well. These claims must be
RFC 3339 timestamps such as `2032-02-29T12:34:56Z` or `2032-02-29T12:34:56.123+05:30`. To use a relative
expiration, pass a `DateTimeImmutable` to `setExpiration()` as in the builder example above.

The typed getters and their corresponding rules require strings for `iss`, `sub`, `aud`, and `jti`.
For example, `getIssuer()` rejects a boolean issuer, and the `IssuedBy` rule fails validation.
The generic `get()` method returns the raw claim value.

## Key Rings

A key ring is a set of named cryptographic keys.

> Key rings are **totally optional** for ordinary PASETOs. If you don't need them, don't build support for them in your 
> application.

For example, if you're rotating keys, you might want to keep accepting tokens issued with the old key until they expire. 
Or you might need to accept tokens from several different identity providers.

You can restrict a `ReceivingKeyRing` to a given version and purpose. Here we're only accepting `v6.public` tokens.

```php
<?php
use ParagonIE\Paseto\{Purpose, ReceivingKeyRing};
use ParagonIE\Paseto\Protocol\Version6;

$pk1 = Version6::generateAsymmetricSecretKey()->getPublicKey();
$pk2 = Version6::generateAsymmetricSecretKey()->getPublicKey();

$receiving = (new ReceivingKeyRing())
    ->setVersion(new Version6())
    ->setPurpose(Purpose::public())
    ->addKey('gandalf0', $pk1)
    ->addKey('legolas1', $pk2);
```

If you try to add a symmetric key to `$receiving`, you'll get an exception.

### Using Key Rings in Builders and Parsers

You can add symmetric keys and private signing keys to a `SendingKeyRing`. Calling `deriveReceivingKeyRing()` gives you 
a `ReceivingKeyRing` with the same symmetric keys and the public key for each signing key.

How do the `Builder` and `Parser` know which key to use? By default, they look for `kid` in the JSON footer. In this 
example, the key's name is `boromir2`.

```php
<?php
use ParagonIE\Paseto\{Builder, Parser, ProtocolCollection, Purpose, SendingKeyRing};
use ParagonIE\Paseto\Protocol\Version6;

$sending = (new SendingKeyRing())
    ->setVersion(new Version6())
    ->setPurpose(Purpose::local())
    ->addKey('boromir2', Version6::generateSymmetricKey());
$receiving = $sending->deriveReceivingKeyRing();

$token = Builder::getLocalWithKeyRing($sending)
    ->setFooterArray(['kid' => 'boromir2'])
    ->setSubject('example')
    ->toString();

$parser = Parser::getLocalWithKeyRing($receiving, ProtocolCollection::v6());
$claims = $parser->parse($token);
```

## Opt-in opaque tokens

If you'd like to leave the header off your tokens, call `setOpaque()` on both the `Builder` and the `Parser`. This works
with both purposes and all versions of PASETO supported by this library.

You'll need a key ring (even if you only have one key) and a non-empty string for the key ID in the footer.

```php
<?php
use ParagonIE\Paseto\{Builder, Parser, ProtocolCollection, Purpose, SendingKeyRing};
use ParagonIE\Paseto\Protocol\Version6;

$key = Version6::generateSymmetricKey();
$sending = (new SendingKeyRing())->setVersion(new Version6())->addKey('1', $key);
$receiving = $sending->deriveReceivingKeyRing();

$builder = Builder::getLocalWithKeyRing($sending)
    ->setFooterArray(['kid' => '1'])
    ->setSubject('example')
    ->setOpaque();
$token = $builder->toString(); // payload.footer

$parser = (new Parser(ProtocolCollection::v6(), Purpose::local(), $receiving))
    ->setOpaque();
$claims = $parser->parse($token);
```

For `public` tokens, use `Builder::getPublicWithKeyRing()` and a signing key. Anyone who has the token can still read 
the claims.

The `Parser` looks up the key by ID and uses it to reconstruct the header. The header and the exact bytes of the footer
are still authenticated. All the usual checks on the version, purpose, implicit assertions and claims still apply. If 
the ID is missing, ambiguous or unknown, the `Parser` rejects the opaque token without trying a default key.

By default, the `Builder` includes the header and the `Parser` requires it. With `setOpaque()`, the `Parser` accepts 
ordinary tokens too. Calling `setOpaque(false)` restores the default behavior on either object. If you'd like to leave 
the original `Builder` alone, `withOpaque()` returns a clone.

You'll get an exception if you call `setOpaque()` without a key ring or try to replace the ring with a single key while
this option is enabled.

JSON footers use `kid` by default. For another footer encoding, configure the same `setKeyIdExtractor(callable)` on both
Builder and Parser. The callback accepts the raw footer and must validate its format and return its unique string key ID.

For example, suppose we'd like to use `key:1` instead of `{"kid":"1"}` with the same `$builder` and `$parser` we used 
above.

```php
<?php
$extractKeyId = static function (string $footer): string {
    if (!str_starts_with($footer, 'key:')) {
        throw new \InvalidArgumentException('Invalid footer format.');
    }
    return substr($footer, 4);
};
$builder->setKeyIdExtractor($extractKeyId)->setFooter('key:1');
$parser->setKeyIdExtractor($extractKeyId);
$claims = $parser->parse($builder->toString());
```

The `Parser` checks the [JSON limits](Features.md#validating-a-json-footer) you've set before it decodes a JSON footer. 
If you supply your own callback, the `Parser` still checks the length for you. Any other checks are up to you.
