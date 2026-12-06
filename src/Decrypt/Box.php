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

    /**
     * @param int<1, max> $size
     *
     * @return Sequence<self>
     */
    public function chunk(int $size): Sequence
    {
        if ($this->value instanceof Str) {
            return $this
                ->value
                ->chunk($size)
                ->map(self::of(...));
        }

        return Sequence::of($this);
    }

    /**
     * @return Sequence<Chain>
     */
    public function followedBy(self $next): Sequence
    {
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

    public function unwrap(): Header|Str
    {
        if ($this->value instanceof Str) {
            return $this->value;
        }

        return Header::of(Str::of($this->value->kdfHeader()));
    }
}
