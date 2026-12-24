<?php

declare(strict_types=1);

namespace Maatify\Crypto\HKDF;

final class HKDFKeyDeriver
{
    /**
     * RFC 5869 compliant expand-only HKDF (HMAC-SHA256).
     * Assumes high-entropy root key provided by KeyRotation.
     */
    public function derive(
        #[\SensitiveParameter] string $rootKey,
        string $context,
        int $length
    ): string {
        $hashLen = 32; // SHA-256 output length in bytes
        $blocks  = (int) ceil($length / $hashLen);

        $okm = '';
        $previousBlock = '';

        for ($i = 1; $i <= $blocks; $i++) {
            $data = $previousBlock . $context . chr($i);

            // hash_hmac with raw_output=true always returns a non-empty string
            $previousBlock = hash_hmac('sha256', $data, $rootKey, true);

            $okm .= $previousBlock;
        }

        return substr($okm, 0, $length);
    }
}
