<?php
declare(strict_types = 1);

namespace Innmind\Encryption\Decrypt;

use Innmind\Encryption\{
    Algorithm,
    DerivationKey,
};
use Innmind\Immutable\Str;

/**
 * @internal
 */
final class Session
{
    private function __construct(
        private Algorithm $algorithm,
        private string $kdfHeader,
        private string $state,
    ) {
    }

    public function algorithm(): Algorithm
    {
        return $this->algorithm;
    }

    public function state(): string
    {
        return $this->state;
    }

    public function kdfHeader(): string
    {
        return $this->kdfHeader;
    }

    public static function new(
        Algorithm $algorithm,
        DerivationKey $key,
        string $kdfHeader,
        Str $header,
    ): self {
        $state = \sodium_crypto_secretstream_xchacha20poly1305_init_pull(
            $header->toString(),
            $key->unwrap(),
        );

        return new self(
            $algorithm,
            $kdfHeader,
            $state,
        );
    }
}
