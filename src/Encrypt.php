<?php
declare(strict_types = 1);

namespace Innmind\Encryption;

use Innmind\Immutable\{
    Sequence,
    Str,
};

final class Encrypt
{
    private function __construct(
        private Password $password,
    ) {
    }

    /**
     * @param Sequence<Str> $chunks
     *
     * @return Sequence<Str>
     */
    public function __invoke(Sequence $chunks): Sequence
    {
        $password = $this->password;

        return Sequence::lazy(static function() use ($chunks, $password) {
            $version = Version::latest();
            $salt = $version->algorithm()->salt()->new();
            $key = $version->algorithm()->hash()->key(
                $password,
                $salt,
                $version->sensitivity(),
            );
            $kdfHeader = $version->kdfHeader($salt);

            [$header, $encrypt] = $version->algorithm()->encrypt(
                $key,
                $kdfHeader,
            );

            yield Sequence::of($kdfHeader, $header);

            yield $chunks
                ->filter(static fn($chunk) => !$chunk->empty())
                ->add(Str::of('')) // to make sure there is always at least one chunk
                ->map(static fn($chunk) => $chunk->toEncoding(Str\Encoding::ascii))
                ->aggregate(
                    static fn(Str $a, Str $b) => match ($b->empty()) {
                        true => $a->chunk(8192), // this removes the appended empty chunk if there's at least one other chunk
                        false => $a
                            ->append($b)
                            ->chunk(8192),
                    },
                )
                ->map(static fn($chunk) => $chunk->toString())
                ->via(Sequence\Position::tag(...))
                ->map($encrypt);

            /** @psalm-suppress InvalidMethodCall */
            $encrypt->destroy();
        })
            ->flatMap(static fn($chunks) => $chunks)
            ->map(Str::of(...))
            ->map(static fn($chunk) => $chunk->toEncoding(Str\Encoding::ascii));
    }

    public static function of(Password $password): self
    {
        return new self($password);
    }
}
