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
final class Chain
{
    private function __construct(
        private Session|Str $value,
        private Algorithm $algorithm,
    ) {
    }

    public static function first(Session $session): self
    {
        return new self($session, $session->algorithm());
    }

    public static function encrypted(Str $chunk, Algorithm $algorithm): self
    {
        return new self($chunk, $algorithm);
    }

    /**
     * @return Sequence<self>
     */
    public function followedBy(Box $next): Sequence
    {
        return Sequence::of(
            $this,
            $next->chain($this->algorithm),
        );
    }

    /**
     * @param int<1, max> $size
     *
     * @return Sequence<self>
     */
    public function chunk(int $size): Sequence
    {
        if ($this->value instanceof Session) {
            return Sequence::of($this);
        }

        $algorithm = $this->algorithm;

        return $this
            ->value
            ->chunk($size + $algorithm->chunk()->size())
            ->map(static fn($chunk) => new self($chunk, $algorithm));
    }

    public function unwrap(): Header|Str
    {
        if ($this->value instanceof Session) {
            return Header::of(Str::of($this->value->kdfHeader()));
        }

        return $this->value;
    }
}
