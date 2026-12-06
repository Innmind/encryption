<?php
declare(strict_types = 1);

namespace Innmind\Encryption\Decrypt;

use Innmind\Immutable\Sequence;
use Innmind\Immutable\Str;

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

    public function unwrap(): Header|Str
    {
        if ($this->value instanceof Str) {
            return $this->value;
        }

        return Header::of(Str::of($this->value->kdfHeader()));
    }
}
