<?php
declare(strict_types = 1);

namespace Innmind\Encryption;

use Innmind\Immutable\{
    Sequence,
    Str,
};

/**
 * @internal
 */
final class Chunk
{
    /**
     * @param int<1, max> $size
     */
    private function __construct(
        private int $size,
    ) {
    }

    /**
     * @param Sequence<Str> $chunks
     *
     * @return Sequence<Str>
     */
    public function __invoke(Sequence $chunks): Sequence
    {
        $size = $this->size;

        return $chunks
            ->add(Str::of('')) // to make sure there is always at least one chunk
            ->map(static fn($chunk) => $chunk->toEncoding(Str\Encoding::ascii))
            ->aggregate(
                static fn(Str $a, Str $b) => match ($b->empty()) {
                    true => $a->chunk($size), // this removes the appended empty chunk if there's at least one other chunk
                    false => $a
                        ->append($b)
                        ->chunk($size),
                },
            );
    }

    /**
     * @internal
     *
     * @param int<1, max> $size
     */
    public static function of(int $size): self
    {
        return new self($size);
    }
}
