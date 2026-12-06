<?php
declare(strict_types = 1);

namespace Innmind\Encryption\Decrypt;

use Innmind\Encryption\Algorithm;
use Innmind\Immutable\{
    Sequence,
    Str,
};

/**
 * @internal
 */
final class Box
{
    private function __construct(
        private Session|Str $value,
    ) {
    }

    public static function of(Session|Str $value): self
    {
        return new self($value);
    }

    public static function empty(): self
    {
        return new self(Str::of('', Str\Encoding::ascii));
    }

    /**
     * @return Sequence<Chain>
     */
    public function followedBy(self $next): Sequence
    {
        if (!($this->value instanceof Session)) {
            // The session must be first value in the sequence. The normal flow
            // is that this method is called for the first 2 values and then it
            // is Chain::followedBy() that's called.
            throw new \LogicException('Corrupted file');
        }

        /**
         * The session can only be the first value
         * @psalm-suppress PossiblyInvalidArgument
         * @psalm-suppress MixedArgument
         * @psalm-suppress PossiblyUndefinedMethod
         */
        return Sequence::of(
            Chain::first($this->value),
            Chain::encrypted($next->value, $this->value->algorithm()),
        );
    }

    public function chain(Algorithm $algorithm): Chain
    {
        /** @psalm-suppress PossiblyInvalidArgument Session can only be the first value */
        return Chain::encrypted($this->value, $algorithm);
    }
}
