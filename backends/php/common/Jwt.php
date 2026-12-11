<?php
// Keys and JSON Web Tokens with nothing but PHP's OpenSSL extension: what a survey host
// needs from a JWT library (spec §1.4, §1.5). In your own code a maintained JWT library,
// configured with an allowed-algorithm list, does the same.

declare(strict_types=1);

namespace Reference\Common;

final class Jwt
{
    public const ALGORITHMS = ['ES256', 'RS256'];

    /** A new RSA key: ['private_pem' => …, 'public_jwk' => […]]. */
    public static function generateKey(): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        openssl_pkey_export($key, $privatePem);
        $rsa = openssl_pkey_get_details($key)['rsa'];

        $jwk = ['kty' => 'RSA', 'n' => self::b64($rsa['n']), 'e' => self::b64($rsa['e'])];
        // The key ID is the key's RFC 7638 thumbprint
        $thumbprint = json_encode(['e' => $jwk['e'], 'kty' => 'RSA', 'n' => $jwk['n']]);
        $jwk += ['use' => 'sig', 'alg' => 'RS256', 'kid' => self::b64(hash('sha256', $thumbprint, true))];

        return ['private_pem' => $privatePem, 'public_jwk' => $jwk];
    }

    /** Signs $claims RS256 with $key (from generateKey), with $typ in the header when given. */
    public static function sign(array $key, array $claims, ?string $typ = null): string
    {
        $header = ['alg' => 'RS256', 'kid' => $key['public_jwk']['kid']];
        if ($typ !== null) {
            $header['typ'] = $typ;
        }

        $input = self::b64(self::json($header)) . '.' . self::b64(self::json($claims));
        openssl_sign($input, $signature, $key['private_pem'], OPENSSL_ALGO_SHA256);

        return $input . '.' . self::b64($signature);
    }

    /**
     * Reads a token's header without trusting it. Returns the header when it has an allowed
     * algorithm, the type $typ and a kid; null otherwise. Any jku, x5u, jwk or x5c in it is
     * ignored: keys come only from the key set this side was configured with.
     */
    public static function header(string $token, string $typ): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        $header = self::decode($parts[0]);
        $valid = is_array($header)
            && in_array($header['alg'] ?? null, self::ALGORITHMS, true)
            && ($header['typ'] ?? null) === $typ
            && is_string($header['kid'] ?? null);

        return $valid ? $header : null;
    }

    /** The claims of an unverified token, to pick which configured issuer it claims to be from. */
    public static function unverifiedClaims(string $token): ?array
    {
        $parts = explode('.', $token);
        return count($parts) === 3 ? self::decode($parts[1]) : null;
    }

    /** Verifies $token's signature with $jwk and returns its claims, or null. */
    public static function verify(string $token, array $jwk): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }
        [$header, $claims, $signature] = $parts;

        $alg = self::decode($header)['alg'] ?? null;
        $signature = self::unb64($signature);
        $pem = self::publicPem($alg, $jwk);
        if ($signature === null || $pem === null) {
            return null;
        }

        if ($alg === 'ES256') {
            // A JWS carries r and s, 32 bytes each; OpenSSL wants them DER-encoded
            if (strlen($signature) !== 64) {
                return null;
            }
            $signature = self::derSequence(
                self::derInteger(substr($signature, 0, 32)) . self::derInteger(substr($signature, 32))
            );
        }

        $valid = openssl_verify("$header.$claims", $signature, $pem, OPENSSL_ALGO_SHA256) === 1;
        return $valid ? self::decode($claims) : null;
    }

    // A PEM public key from a JWK, when the JWK fits the algorithm
    private static function publicPem(?string $alg, array $jwk): ?string
    {
        if (($jwk['use'] ?? 'sig') !== 'sig') {
            return null;
        }

        if ($alg === 'RS256' && ($jwk['kty'] ?? null) === 'RSA' && isset($jwk['n'], $jwk['e'])) {
            $n = self::unb64($jwk['n']);
            $e = self::unb64($jwk['e']);
            // spec §1.4: at least 2048 bits
            if ($n === null || $e === null || strlen(ltrim($n, "\x00")) < 256) {
                return null;
            }
            // SubjectPublicKeyInfo with the rsaEncryption OID and the key as a BIT STRING
            $algorithm = self::derSequence("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
            $key = self::derSequence(self::derInteger($n) . self::derInteger($e));
            return self::pem(self::derSequence($algorithm . self::der(0x03, "\x00" . $key)));
        }

        if ($alg === 'ES256' && ($jwk['kty'] ?? null) === 'EC' && ($jwk['crv'] ?? null) === 'P-256'
            && isset($jwk['x'], $jwk['y'])) {
            $x = self::unb64($jwk['x']);
            $y = self::unb64($jwk['y']);
            if ($x === null || $y === null || strlen($x) !== 32 || strlen($y) !== 32) {
                return null;
            }
            // SubjectPublicKeyInfo for id-ecPublicKey on prime256v1, then the point 04 || x || y
            $prefix = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200');
            return self::pem($prefix . "\x04" . $x . $y);
        }

        return null;
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || ord($bytes[0]) >= 0x80) {
            $bytes = "\x00" . $bytes;
        }
        return self::der(0x02, $bytes);
    }

    private static function derSequence(string $content): string
    {
        return self::der(0x30, $content);
    }

    private static function der(int $tag, string $content): string
    {
        $length = strlen($content);
        if ($length < 0x80) {
            return chr($tag) . chr($length) . $content;
        }
        $lengthBytes = ltrim(pack('N', $length), "\x00");
        return chr($tag) . chr(0x80 | strlen($lengthBytes)) . $lengthBytes . $content;
    }

    /** A random identifier, for jtis, codes and session IDs. */
    public static function randomId(): string
    {
        return self::b64(random_bytes(16));
    }

    public static function b64(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function unb64(string $text): ?string
    {
        if (!preg_match('/\A[A-Za-z0-9_-]*\z/', $text)) {
            return null;
        }
        $bytes = base64_decode(strtr($text, '-_', '+/'), true);
        return $bytes === false ? null : $bytes;
    }

    private static function decode(string $part): ?array
    {
        $json = self::unb64($part);
        $value = $json === null ? null : json_decode($json, true);
        return is_array($value) && !array_is_list($value) ? $value : null;
    }

    private static function json(array $value): string
    {
        return json_encode($value, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }
}
