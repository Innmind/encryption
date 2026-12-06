<?php
declare(strict_types = 1);

namespace Innmind\Encryption;

use Innmind\Frame\Frame;
use Innmind\Immutable\Str;

enum Version
{
    case v1;

    /**
     * @psalm-pure
     */
    public static function of(Str $value): self
    {
        return match ($value->toString()) {
            "IE@\x01" => self::v1,
        };
    }

    /**
     * @psalm-pure
     */
    public static function latest(): self
    {
        return self::v1;
    }

    public function sensitivity(): Sensitivity
    {
        return match ($this) {
            self::v1 => Sensitivity::moderate,
        };
    }

    public function algorithm(): Algorithm
    {
        return match ($this) {
            self::v1 => Algorithm::xchacha20poly1305,
        };
    }

    /**
     * @return non-empty-string
     */
    public function kdfHeader(string $salt, ?Sensitivity $sensitivity = null): string
    {
        $sensitivity ??= $this->sensitivity();

        return \sprintf(
            '%s%s%s',
            $this->toString(),
            $salt,
            $sensitivity->pack(),
        );
    }

    /**
     * @return Frame<Decrypt\Session>
     */
    public function frame(Password $password): Frame
    {
        return $this
            ->algorithm()
            ->salt()
            ->frame()
            ->flatMap(
                fn($salt) => $this
                    ->sensitivity()
                    ->frame()
                    ->map(static fn($limits) => [$salt, $limits]),
            )
            ->flatMap(function($tuple) use ($password) {
                [$salt, $limits] = $tuple;
                $version = $this;
                $algorithm = $this->algorithm();
                $sensitivity = $this->sensitivity();

                return $algorithm
                    ->frame()
                    ->map(static fn($header) => $algorithm->decrypt(
                        $version,
                        $sensitivity,
                        $password,
                        $salt,
                        $limits,
                        $header,
                    ));
            });
    }

    /**
     * @return non-empty-string
     */
    public function toString(): string
    {
        return match ($this) {
            self::v1 => "IE@\x01",
        };
    }
}
