<?php
declare(strict_types = 1);

namespace Innmind\Encryption\Algorithm;

/**
 * @psalm-immutable
 */
enum Chunk
{
    case xchacha20poly1305;

    /**
     * @return int<1, max>
     */
    public function size(): int
    {
        return match ($this) {
            self::xchacha20poly1305 => \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
        };
    }
}
