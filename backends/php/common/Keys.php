<?php
// Signing keys: an RSA key pair per part, made on first use, and its public half as a JWK
// for the part's key set (spec §1.5). Signing and verifying are left to the libraries.

declare(strict_types=1);

namespace Reference\Common;

final class Keys
{
    /** A new RSA key: ['private_pem' => …, 'public_jwk' => […]], its kid the RFC 7638 thumbprint. */
    public static function generate(): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        openssl_pkey_export($key, $privatePem);
        $rsa = openssl_pkey_get_details($key)['rsa'];

        $jwk = ['kty' => 'RSA', 'n' => self::b64($rsa['n']), 'e' => self::b64($rsa['e'])];
        $thumbprint = json_encode(['e' => $jwk['e'], 'kty' => 'RSA', 'n' => $jwk['n']]);
        $jwk += ['use' => 'sig', 'alg' => 'RS256', 'kid' => self::b64(hash('sha256', $thumbprint, true))];

        return ['private_pem' => $privatePem, 'public_jwk' => $jwk];
    }

    /** A random identifier, for jtis, session IDs and requests. */
    public static function randomId(): string
    {
        return self::b64(random_bytes(16));
    }

    private static function b64(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
