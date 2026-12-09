<?php

namespace App\Services;

/**
 * Proves the caller controls a domain before anything else in the platform
 * will touch it. Verification is a DNS TXT record under a namespaced
 * subdomain (never the bare apex, so we never collide with the domain's
 * other TXT records such as SPF): the caller is asked to publish
 *
 *     _hackx-verification.<domain>  TXT  "hackx-verify=<token>"
 *
 * and verification just checks that record exists and matches the token
 * we handed out. This proves DNS control, which is the same bar every
 * major CA and cloud provider uses for domain-ownership checks.
 */
class DomainVerificationService
{
    private const PREFIX = '_hackx-verification.';
    private const RECORD_PREFIX = 'hackx-verify=';

    /** @var callable(string):array<int,string> */
    private $txtLookup;

    /**
     * @param callable(string):array<int,string>|null $txtLookup Injectable
     *        lookup of "record host" -> raw TXT values, for testability.
     *        Defaults to a real dns_get_record(..., DNS_TXT) call.
     */
    public function __construct(?callable $txtLookup = null)
    {
        $this->txtLookup = $txtLookup ?? [$this, 'systemTxtLookup'];
    }

    public function generateToken(): string
    {
        return bin2hex(random_bytes(20));
    }

    public function recordNameFor(string $domain): string
    {
        return self::PREFIX . $this->normalize($domain);
    }

    public function verify(string $domain, string $expectedToken): bool
    {
        $recordHost = $this->recordNameFor($domain);
        $values = ($this->txtLookup)($recordHost);
        $needle = self::RECORD_PREFIX . $expectedToken;

        foreach ($values as $value) {
            if (hash_equals($needle, trim($value))) {
                return true;
            }
        }
        return false;
    }

    private function normalize(string $domain): string
    {
        $domain = strtolower(trim($domain));
        $domain = preg_replace('#^https?://#', '', $domain);
        $domain = rtrim($domain, '/');
        return $domain;
    }

    /** @return array<int,string> */
    private function systemTxtLookup(string $recordHost): array
    {
        $out = [];
        foreach (@dns_get_record($recordHost, DNS_TXT) ?: [] as $r) {
            if (!empty($r['txt'])) {
                $out[] = $r['txt'];
            } elseif (!empty($r['entries'])) {
                $out[] = implode('', $r['entries']);
            }
        }
        return $out;
    }
}
