# PASETO Features

PASETO is a security token format that uses protocol versioning instead of in-band negotiation to provide maximum 
security but still allow seamless migrations.

Within each [**Protocol Version**](https://github.com/paseto-standard/paseto-spec/tree/master/docs/01-Protocol-Versions#versions),
there are two types of tokens (one for each **Purpose**).

Within each **Protocol Version**, there are two types of tokens (one for each **Purpose**):

* `local` tokens are *encrypted*. Anyone who has the shared key can decrypt your tokens and create new ones.
* `public` tokens are *signed* but NOT encrypted. Anyone can read the claims, and anyone who has your public key can
  verify the signature. Only someone with your secret key can sign tokens on your behalf.

Some systems find "local" tokens appropriate, but do not wish to encrypt their claims.
For those systems, investigate whether the [optional footer](#optional-footer) is appropriate
for storing your claims.

Other systems find "public" tokens appropriate, but want to encrypt the token's
contents. For these systems, public-key encryption has been defined in a PASETO
extension called [PASERK](https://github.com/paseto-standard/paserk).

With six versions and two purposes, there are twelve combinations you might
encounter in the wild. Version 4 of our PHP library supports v3 through v6.

* v3.local
* v3.public
* v4.local
* v4.public
* v5.local
* v5.public
* v6.local
* v6.public

By default, PASETO uses JSON for encoding claims. In the future, someone may define PASETO
with a different encoding schema. This will be registered as a unique identifier that is
suffixed to the version.

For example, PASETO over CBOR might be defined as `c`, yielding `v6c.local` and `v6c.public`
when used with Version 6. This will **NOT** change the underlying cryptography (beyond
the fact that the header is always authenticated, and the suffix exists in the header).

## Specifying Version and Purpose

In PASETO, the Version and Purpose are a part of the cryptographic material's identity
(not just its raw bytes). That means that each key can be used with at most one of the
12 combinations of version and purpose.

The Builder and Parser features similarly expect a specific version and purpose to be
defined.

This can be visualized as follows:

```php
<?php
use ParagonIE\Paseto\Builder;
use ParagonIE\Paseto\Protocol\Version4;

$key = Version4::generateSymmetricKey();
$builder = Builder::getLocal($key);
```

## Optional Footer

Without a footer, an ordinary PASETO has three parts, separated by periods.

    [version].[purpose].[data]

If you'd like to append some data to the end of a PASETO, you can add a footer.

    [version].[purpose].[data].[footer]

The footer is authenticated, but anyone who has the token can read it (even if it's a `local` token).

You can pass any string to `setFooter()`. If you'd rather work with PHP arrays, `setFooterArray()` will JSON-encode the
array for you.

```php
<?php
use ParagonIE\Paseto\Builder;
use ParagonIE\Paseto\Protocol\Version4;

$key = Version4::generateSymmetricKey();
$token = Builder::getLocal($key)
    ->setFooterArray(['foo' => 'bar'])
    ->toString();
```

### Validating a JSON footer

If you're using a [key ring](README.md#key-rings), the `Parser` needs to know which key to use *before* it can verify 
the token. By default, it gets the key ID from the JSON footer.

To limit how much JSON the `Parser` will decode at this point, use `setMaxJsonLength()`, `setMaxClaimCount()`, and
`setMaxClaimDepth()`. These limits also apply to the claims.

The `FooterJSON` rule runs *after* the token has been verified. If you'd like to set separate limits for the footer, 
here's how you'd do it with the `$key` and `$token` from above.

```php
<?php
use ParagonIE\Paseto\{Parser, ProtocolCollection};
use ParagonIE\Paseto\Rules\FooterJSON;

$footerRule = (new FooterJSON())
    ->setMaxLength(1024)
    ->setMaxKeys(16)
    ->setMaxDepth(3);

$parser = Parser::getLocal($key, ProtocolCollection::v4())
    ->addRule($footerRule);
$parsed = $parser->parse($token);
```

## Implicit Assertions

[Implicit assertions](https://github.com/paseto-standard/paseto-spec/blob/master/docs/Rationale-V3-V4.md#implicit-assertions-feature)
are authenticated like the optional footer, but never stored in the PASETO. You can use them with v3 through v6.

Suppose you want to make sure a token you issued for one customer can't be used by another. If your application already 
knows the customer ID, you can pass it to both the `Builder` and the `Parser`. If you have more than one assertion, be 
sure to pass them in the same order.

```php
<?php
use ParagonIE\Paseto\{Builder, Parser, ProtocolCollection};
use ParagonIE\Paseto\Protocol\Version4;

$key = Version4::generateSymmetricKey();
$token = Builder::getLocal($key)
    ->setImplicitAssertions(['customer-id' => 123456])
    ->toString();

$parser = Parser::getLocal($key, ProtocolCollection::v4())
    ->setImplicitAssertions(['customer-id' => 123456]);
$parsed = $parser->parse($token);
```

Try changing the customer ID in the `Parser` to `234567`. Verification will fail, even though you're using the same key.

This helps prevent
[confused deputy attacks](https://cloud.google.com/kms/docs/additional-authenticated-data#confused_deputy_attack_example)
across customer accounts *without* disclosing the customer ID in the token.
