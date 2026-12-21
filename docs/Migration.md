# PASETO Migration Guide

## Upgrading from version 3 to version 4 of the PHP library

* You'll need [PHP 8.3 or newer](../README.md#php-paseto-library-version-4) with the GMP, JSON, and OpenSSL extensions.
* The default protocol for `new Builder()` and `SymmetricKey::generate()` has changed from `Version4` to **`Version6`**. 
  If you were relying on the default, you'll need to specify the version before you upgrade.
* By default, the `Parser` now allows v5 and v6 in addition to v3 and v4.

You can keep using v4 tokens. If you [stored your keys](README.md#storing-asymmetric-keys) as Base64url strings, make 
sure you're decoding them with the v4 key classes. For example, to load a v4 signing key, use
`ParagonIE\Paseto\Keys\Version4\AsymmetricSecretKey::fromEncodedString()`.

`Builder::getLocal()` and `Builder::getPublic()` will use the version of the key you give them unless you specify one 
yourself. If you only want to accept v4 tokens, pass `ProtocolCollection::v4()` to your `Parser`.

If you do decide to switch to v5 or v6, generate new keys and make sure your applications can read the new tokens before
you start issuing them.

## Upgrading from version 2 to version 3 of the PHP library

* You'll need PHP 8.1 or newer.
* We've dropped support for v1 and v2 tokens and removed their key classes.
* The default protocol is still `Version4`.

If you're still using v1 or v2, you can switch to v3 or v4 while you're running version 2 of our PHP library. Wait for 
the old tokens to expire (or replace them) before you upgrade.

## Upgrading from version 1 to version 2 of the PHP library

* You'll need PHP 7.1 or newer with the GMP, JSON, and OpenSSL extensions.
* The default protocol has changed from `Version2` to **`Version4`**. If you were relying on the default and want to 
  keep issuing v2 tokens, you'll need to specify `Version2` before you upgrade.

## Cryptographic Keys

One of the assumptions in PASETO's design is that a single cryptographic key is only ever used with a single version 
and purpose.

Even if two versions use keys of the same length, we strongly recommend against copying the raw key material from one 
version to another. Cryptographic keys are cheap. Just generate new ones for the new version.

Keep your old keys around for as long as you need to verify or decrypt the old tokens.
