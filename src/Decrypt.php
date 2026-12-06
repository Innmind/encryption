<?php
declare(strict_types = 1);

namespace Innmind\Encryption;

use Innmind\Frame\Frame;
use Innmind\Immutable\{
    Sequence,
    Str,
};

final class Decrypt
{
    private const int CHUNK = 8192 + \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;

    /** @var Frame<Decrypt\Session> */
    private Frame $decode;

    private function __construct(
        Password $password,
    ) {
        $this->decode = Frame::chunk(4)
            ->map(Version::of(...))
            ->flatMap(
                static fn($version) => $version->frame($password),
            );
    }

    /**
     * @param Sequence<Str> $chunks
     *
     * @return Sequence<Str>
     */
    public function __invoke(Sequence $chunks): Sequence
    {
        $decode = $this->decode;

        return Sequence::lazy(static function() use ($decode, $chunks) {
            $state = '';
            $decode = $decode
                ->map(static function($session) use (&$state) {
                    $state = $session->state();

                    return $session->kdfHeader();
                })
                ->map(Str::of(...))
                ->map(Decrypt\Header::of(...))
                ->passthrough();

            /** @psalm-suppress MixedArgumentTypeCoercion */
            yield $chunks
                ->via($decode)
                ->filter(static fn($chunk) => $chunk instanceof Decrypt\Header || !$chunk->empty())
                ->flatMap(static fn($chunk) => match (true) {
                    $chunk instanceof Str => $chunk->chunk(self::CHUNK),
                    default => Sequence::of($chunk),
                })
                ->aggregate(static fn(Decrypt\Header|Str $a, Str $b) => match (true) {
                    $a instanceof Str => $a->append($b)->chunk(self::CHUNK),
                    default => Sequence::of($a, $b),
                })
                ->map(Decrypt\Chunk::of(...))
                ->prepend(Sequence::of(Decrypt\Chunk::none()))
                ->aggregate(static fn(Decrypt\Chunk|Decrypt\Pull $a, Decrypt\Chunk $b) => $a->and($b))
                ->map(static function($pull) use (&$state) {
                    [$plain, $state] = $pull($state);

                    return $plain;
                })
                ->via(Sequence\Position::tag(...))
                ->map(
                    static fn($value) => $value
                        ->unwrap()
                        ->validate($value->position()),
                );

            \sodium_memzero($state);
        })
            ->flatMap(static fn($chunks) => $chunks)
            ->map(static fn($chunk) => $chunk->toEncoding(Str\Encoding::ascii));
    }

    public static function of(Password $password): self
    {
        return new self($password);
    }
}
