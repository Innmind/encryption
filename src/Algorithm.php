<?php
declare(strict_types = 1);

namespace Innmind\Encryption;

use Innmind\Immutable\Sequence;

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
}
