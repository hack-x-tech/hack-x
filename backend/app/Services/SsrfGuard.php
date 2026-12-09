<?php

namespace App\Services;

use InvalidArgumentException;
use RuntimeException;

/**
 * Blocks requests from ever reaching a private, loopback, link-local,
 * reserved or otherwise non-public address. Every outbound check in this
 * platform (DNS verification aside) must resolve its target through this
 * guard before opening a socket, and must re-check every redirect hop,
 * because a target can legitimately resolve to a public IP on first lookup
 * and then redirect to http://127.0.0.1/ or http://169.254.169.254/ (cloud
 * metadata endpoints) to reach something the operator never authorised.
 */
class SsrfGuard
{
    /** @var callable(string):array<int,string> */
    private $resolver;

    /**
     * @param callable(string):array<int,string>|null $resolver Injectable
     *        hostname -> [ip,...] resolver, so this class is unit-testable
     *        without real DNS. Defaults to gethostbynamel()/AAAA lookups.
     */
    public function __construct(?callable $resolver = null)
    {
        $this->resolver = $resolver ?? [$this, 'systemResolve'];
    }

    /**
     * Validate a user-supplied URL's scheme and host, resolve it, and
     * return the first public IP found. Throws if the host is missing,
     * the scheme isn't http/https, or every resolved address is private.
     *
     * @return array{host:string, ip:string, port:int}
     */
    public function assertPublicTarget(string $url): array
    {
        $parts = parse_url($url);
        if ($parts === false || empty($parts['host'])) {
            throw new InvalidArgumentException('Could not parse a host from the given URL.');
        }
        $scheme = strtolower($parts['scheme'] ?? '');
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new InvalidArgumentException('Only http and https targets are supported.');
        }

        $host = $parts['host'];
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);

        if (!in_array($port, [80, 443], true)) {
            throw new InvalidArgumentException('Only ports 80 and 443 are supported.');
        }

        // A literal IP in the URL still has to pass the same check.
        $candidates = filter_var($host, FILTER_VALIDATE_IP)
            ? [$host]
            : ($this->resolver)($host);

        if (empty($candidates)) {
            throw new RuntimeException("Could not resolve {$host}.");
        }

        foreach ($candidates as $ip) {
            if ($this->isPublic($ip)) {
                return ['host' => $host, 'ip' => $ip, 'port' => $port];
            }
        }

        throw new RuntimeException("{$host} resolves only to private or reserved addresses; refusing to connect.");
    }

    /**
     * True only for an address with no legitimate reason to be the
     * destination of a server-side assessment request: loopback,
     * link-local (incl. the 169.254.169.254 cloud metadata address),
     * private RFC1918/RFC4193 ranges, multicast, and other reserved blocks.
     */
    public function isPublic(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false;
    }

    /** @return array<int,string> */
    private function systemResolve(string $host): array
    {
        $ips = [];
        foreach (@dns_get_record($host, DNS_A) ?: [] as $r) {
            if (!empty($r['ip'])) {
                $ips[] = $r['ip'];
            }
        }
        foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $r) {
            if (!empty($r['ipv6'])) {
                $ips[] = $r['ipv6'];
            }
        }
        return $ips;
    }
}
