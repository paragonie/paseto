<?php
declare(strict_types=1);
namespace ParagonIE\Paseto;

use ParagonIE\Paseto\Exception\{
    EncodingException,
    ExceptionCode,
    NotFoundException,
    PasetoException
};
use ParagonIE\Paseto\Traits\RegisteredClaims;
use DateTime;
use DateTimeInterface;
use function array_key_exists,
    is_array,
    is_string,
    json_decode,
    json_encode,
    preg_match;

/**
 * Class JsonToken
 * @package ParagonIE\Paseto
 * @api
 */
class JsonToken
{
    use RegisteredClaims;

    /** @var array<string, mixed> */
    protected array $claims = [];

    /** @var string $footer */
    protected string $footer = '';

    /**
     * @param Builder $builder
     *
     * @return Builder
     */
    public function build(Builder $builder): Builder
    {
        return $builder->setJsonToken($this);
    }

    /**
     * Get any arbitrary claim.
     *
     * @param string $claim
     * @return mixed
     *
     * @throws PasetoException
     */
    public function get(string $claim): mixed
    {
        if (array_key_exists($claim, $this->claims)) {
            return $this->claims[$claim];
        }
        throw new NotFoundException(
            'Claim not found: ' . $claim,
            ExceptionCode::SPECIFIED_CLAIM_NOT_FOUND
        );
    }

    /**
     * @throws PasetoException
     */
    private function getStringClaim(string $claim): string
    {
        $value = $this->get($claim);
        if (!is_string($value)) {
            throw new EncodingException(
                "Claim '$claim' must be a string.",
                ExceptionCode::PAYLOAD_JSON_ERROR
            );
        }
        return $value;
    }

    /**
     * @throws PasetoException
     */
    private function getDateTimeClaim(string $claim): DateTime
    {
        $value = $this->getStringClaim($claim);
        $pattern = '/\A(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6})\d*)?'
            . '(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\z/';
        if (preg_match($pattern, $value, $parts) === 1) {
            $date = DateTime::createFromFormat(
                '!Y-m-d\TH:i:s.uP',
                $parts[1] . '.' . ($parts[2] ?: '0') . $parts[3]
            );

            // PHP can normalize impossible dates and times with only a warning. Reject them.
            if ($date !== false && DateTime::getLastErrors() === false) {
                return $date;
            }
        }
        throw new EncodingException(
            "Claim '$claim' must be an RFC 3339 timestamp.",
            ExceptionCode::PAYLOAD_JSON_ERROR
        );
    }

    /**
     * Get the 'aud' claim.
     *
     * @return string
     *
     * @throws PasetoException
     */
    public function getAudience(): string
    {
        return $this->getStringClaim('aud');
    }

    /**
     * Get all the claims stored in this Paseto.
     *
     * @return array
     */
    public function getClaims(): array
    {
        return $this->claims;
    }

    /**
     * Get the 'exp' claim.
     *
     * @return DateTime
     *
     * @throws PasetoException
     */
    public function getExpiration(): DateTime
    {
        return $this->getDateTimeClaim('exp');
    }

    /**
     * Get the footer as a string.
     *
     * @return string
     */
    public function getFooter(): string
    {
        return $this->footer;
    }

    /**
     * Get the footer as an array. Assumes JSON.
     *
     * @return array
     *
     * @throws PasetoException
     */
    public function getFooterArray(): array
    {
        /** @var array|bool $decoded */
        $decoded = json_decode($this->footer, true);
        if (!is_array($decoded)) {
            throw new EncodingException(
                'Footer is not a valid JSON object',
                ExceptionCode::FOOTER_JSON_ERROR
            );
        }
        return $decoded;
    }

    /**
     * Get the 'iat' claim.
     *
     * @return DateTime
     *
     * @throws PasetoException
     */
    public function getIssuedAt(): DateTime
    {
        return $this->getDateTimeClaim('iat');
    }

    /**
     * Get the 'iss' claim.
     *
     * @return string
     *
     * @throws PasetoException
     */
    public function getIssuer(): string
    {
        return $this->getStringClaim('iss');
    }

    /**
     * Get the 'jti' claim.
     *
     * @return string
     *
     * @throws PasetoException
     */
    public function getJti(): string
    {
        return $this->getStringClaim('jti');
    }

    /**
     * Get the 'nbf' claim.
     *
     * @return DateTime
     *
     * @throws PasetoException
     */
    public function getNotBefore(): DateTime
    {
        return $this->getDateTimeClaim('nbf');
    }

    /**
     * Get the 'sub' claim.
     *
     * @return string
     * @throws PasetoException
     */
    public function getSubject(): string
    {
        return $this->getStringClaim('sub');
    }

    /**
     * Checks to see if an arbitrary claim exists.
     *
     * @param string $claim
     * @return bool
     */
    public function has(string $claim): bool
    {
        return array_key_exists($claim, $this->claims);
    }

    /**
     * Set a claim to an arbitrary value.
     *
     * @param string $claim
     * @param mixed $value
     * @return self
     */
    public function set(string $claim, $value): self
    {
        $this->claims[$claim] = $value;
        return $this;
    }

    /**
     * Set the 'aud' claim.
     *
     * @param string $aud
     * @return self
     */
    public function setAudience(string $aud): self
    {
        $this->claims['aud'] = $aud;
        return $this;
    }

    /**
     * Set an array of claims in one go.
     *
     * @param array<string, mixed> $claims
     * @return self
     */
    public function setClaims(array $claims): self
    {
        $this->claims = $claims + $this->claims;
        return $this;
    }

    /**
     * Set the 'exp' claim.
     *
     * @param DateTimeInterface|null $time
     * @return self
     */
    public function setExpiration(?DateTimeInterface $time = null): self
    {
        if (!$time) {
            $time = new DateTime('NOW');
        }
        $this->claims['exp'] = $time->format(DateTime::ATOM);
        return $this;
    }

    /**
     * Set the footer.
     *
     * @param string $footer
     * @return self
     */
    public function setFooter(string $footer = ''): self
    {
        $this->footer = $footer;
        return $this;
    }

    /**
     * Set the footer, given an array of data. Converts to JSON.
     *
     * @param array $footer
     * @return self
     * @throws PasetoException
     */
    public function setFooterArray(array $footer = []): self
    {
        $encoded = json_encode($footer);
        if (!is_string($encoded)) {
            throw new EncodingException(
                'Could not encode array into JSON',
                ExceptionCode::FOOTER_JSON_ERROR
            );
        }
        return $this->setFooter($encoded);
    }

    /**
     * Set the 'iat' claim.
     *
     * @param DateTimeInterface|null $time
     * @return self
     */
    public function setIssuedAt(?DateTimeInterface $time = null): self
    {
        if (!$time) {
            $time = new DateTime('NOW');
        }
        $this->claims['iat'] = $time->format(DateTime::ATOM);
        return $this;
    }

    /**
     * Set the 'iss' claim.
     *
     * @param string $iss
     * @return self
     */
    public function setIssuer(string $iss): self
    {
        $this->claims['iss'] = $iss;
        return $this;
    }

    /**
     * Set the 'jti' claim.
     *
     * @param string $id
     * @return self
     */
    public function setJti(string $id): self
    {
        $this->claims['jti'] = $id;
        return $this;
    }

    /**
     * Set the 'nbf' claim.
     *
     * @param DateTimeInterface|null $time
     * @return self
     */
    public function setNotBefore(?DateTimeInterface $time = null): self
    {
        if (!$time) {
            $time = new DateTime('NOW');
        }
        $this->claims['nbf'] = $time->format(DateTime::ATOM);
        return $this;
    }

    /**
     * Set the 'sub' claim.
     *
     * @param string $sub
     * @return self
     */
    public function setSubject(string $sub): self
    {
        $this->claims['sub'] = $sub;
        return $this;
    }

    /**
     * Return a new JsonToken instance with a changed claim.
     *
     * @param string $claim
     * @param mixed $value
     * @return self
     */
    public function with(string $claim, $value): self
    {
        return (clone $this)->set($claim, $value);
    }

    /**
     * Return a new JsonToken instance with a changed 'aud' claim.
     *
     * @param string $aud
     * @return self
     */
    public function withAudience(string $aud): self
    {
        return (clone $this)->setAudience($aud);
    }

    /**
     * Return a new JsonToken instance with an array of changed claims.
     *
     * @param array<string, mixed> $claims
     * @return self
     */
    public function withClaims(array $claims): self
    {
        return (clone $this)->setClaims($claims);
    }

    /**
     * Return a new JsonToken instance with a changed 'exp' claim.
     *
     * @param DateTimeInterface|null $time
     * @return self
     */
    public function withExpiration(?DateTimeInterface $time = null): self
    {
        return (clone $this)->setExpiration($time);
    }

    /**
     * Return a new JsonToken instance with a changed footer.
     *
     * @param string $footer
     * @return self
     */
    public function withFooter(string $footer = ''): self
    {
        return (clone $this)->setFooter($footer);
    }

    /**
     * Return a new JsonToken instance with a changed footer,
     * representing the JSON-encoded array provided.
     *
     * @param array $footer
     * @return self
     * @throws PasetoException
     */
    public function withFooterArray(array $footer = []): self
    {
        return (clone $this)->setFooterArray($footer);
    }

    /**
     * Return a new JsonToken instance with a changed 'iat' claim.
     *
     * @param DateTimeInterface|null $time
     * @return self
     */
    public function withIssuedAt(?DateTimeInterface $time = null): self
    {
        return (clone $this)->setIssuedAt($time);
    }

    /**
     * Return a new JsonToken instance with a changed 'iss' claim.
     *
     * @param string $iss
     * @return self
     */
    public function withIssuer(string $iss): self
    {
        return (clone $this)->setIssuer($iss);
    }

    /**
     * Return a new JsonToken instance with a changed 'jti' claim.
     *
     * @param string $id
     * @return self
     */
    public function withJti(string $id): self
    {
        return (clone $this)->setJti($id);
    }

    /**
     * Return a new JsonToken instance with a changed 'nbf' claim.
     *
     * @param DateTimeInterface|null $time
     * @return self
     */
    public function withNotBefore(?DateTimeInterface $time = null): self
    {
        return (clone $this)->setNotBefore($time);
    }

    /**
     * Return a new JsonToken instance with a changed 'sub' claim.
     *
     * @param string $sub
     * @return self
     */
    public function withSubject(string $sub): self
    {
        return (clone $this)->setSubject($sub);
    }
}
