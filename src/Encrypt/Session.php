<?php

declare(strict_types = 1);

namespace Innmind\Encryption\Encrypt;

use Innmind\Encryption\{
    Algorithm,
    DerivationKey,
};
use Innmind\Immutable\Sequence\Positionned;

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

    /**
     * @param Positionned<string> $value
     */
    public function __invoke(Positionned $value): string
    {
        $encrypted = \sodium_crypto_secretstream_xchacha20poly1305_push(
            $this->state,
            $value->unwrap(),
            match ($value->first()) {
                true => $this->kdfHeader,
                false => '',
            },
            match ($value->last()) {
                true => \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
                false => \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
            },
        );

        if ($value->first()) {
            $this->kdfHeader = ''; // no need to keep it in memory
        }

        return $encrypted;
    }

    /**
     * @return array{string, self}
     */
    public static function new(
        Algorithm $algorithm,
        DerivationKey $key,
        string $kdfHeader,
    ): array {
        /**
         * @var string $state
         * @var string $header
         */
        [$state, $header] = \sodium_crypto_secretstream_xchacha20poly1305_init_push($key->unwrap());
        $key->destroy();

        return [$header, new self($algorithm, $kdfHeader, $state)];
    }

    public function destroy(): void
    {
        /** @psalm-suppress PossiblyNullPropertyAssignmentValue */
        \sodium_memzero($this->state);
    }
}
