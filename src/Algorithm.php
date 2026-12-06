<?php
declare(strict_types = 1);

namespace Innmind\Encryption;

use Innmind\Frame\Frame;
use Innmind\Immutable\{
    Sequence,
    Str,
};

enum Algorithm
{
    case xchacha20poly1305;

    public function hash(): Algorithm\Hash
    {
        return match ($this) {
            self::xchacha20poly1305 => Algorithm\Hash::xchacha20poly1305,
        };
    }

    public function salt(): Algorithm\Salt
    {
        return match ($this) {
            self::xchacha20poly1305 => Algorithm\Salt::xchacha20poly1305,
        };
    }

    public function chunk(): Algorithm\Chunk
    {
        return match ($this) {
            self::xchacha20poly1305 => Algorithm\Chunk::xchacha20poly1305,
        };
    }

    /**
     * @return Frame<Str>
     */
    public function frame(): Frame
    {
        return match ($this) {
            self::xchacha20poly1305 => Frame::chunk(\SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES),
        };
    }

    /**
     * @return array{Sequence<string>, Encrypt\Session}
     */
    public function encrypt(
        Version $version,
        Sensitivity $sensitivity,
        Password $password,
    ): array {
        $salt = $this->salt()->new();
        $key = $this->hash()->key(
            $password,
            $salt,
            $sensitivity,
        );
        $kdfHeader = $version->kdfHeader($salt, $sensitivity);

        [$header, $session] = Encrypt\Session::new(
            $this,
            $key,
            $kdfHeader,
        );
        $key->destroy();

        return [Sequence::of($kdfHeader, $header), $session];
    }

    public function decrypt(
        Version $version,
        Sensitivity $sensitivity,
        Password $password,
        Str $salt,
        Sensitivity $limits,
        Str $header,
    ): Decrypt\Session {
        $key = $this->hash()->key(
            $password,
            $salt->toString(),
            $sensitivity,
        );
        $kdfHeader = $version->kdfHeader($salt->toString(), $limits);

        $session = Decrypt\Session::new(
            $this,
            $key,
            $kdfHeader,
            $header,
        );
        $key->destroy();

        return $session;
    }
}
