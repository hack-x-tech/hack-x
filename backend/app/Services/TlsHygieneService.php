<?php

namespace App\Services;

use RuntimeException;

/**
 * Passive, read-only TLS and security-header hygiene check — the same
 * information a browser reads on every normal page load (certificate
 * metadata and response headers), never an exploit attempt, a login
 * attempt, a port scan, or anything that writes to the target. Only
 * runs against a domain that has already passed DomainVerificationService.
 */
class TlsHygieneService
{
    private const MIN_HSTS_MAX_AGE = 15552000; // 180 days, a common baseline
    private const EXPIRY_WARN_WINDOW_DAYS = 14;

    public function __construct(private SsrfGuard $guard)
    {
    }

    /**
     * Run the full check against a verified domain and return a report.
     * This is the method the controller calls; it does the real network
     * I/O and is guarded at every hop. The pure-logic pieces it calls
     * (evaluateCertificate, scoreHeaders) are unit-tested separately.
     *
     * @return array{target:string, certificate:array, redirect:array, headers:array}
     */
    public function assess(string $domain): array
    {
        $target = $this->guard->assertPublicTarget("https://{$domain}/");

        $cert = $this->fetchCertificate($target['host'], $target['ip'], $target['port']);
        $certReport = $this->evaluateCertificate($cert, $target['host']);

        $redirectReport = $this->checkHttpsRedirect($target['host']);
        $headers = $this->fetchHeaders($target['host']);
        $headerReport = $this->scoreHeaders($headers);

        return [
            'target' => $target['host'],
            'certificate' => $certReport,
            'redirect' => $redirectReport,
            'headers' => $headerReport,
        ];
    }

    /**
     * @param array{validFrom_time_t?:int, validTo_time_t?:int, subject?:array, extensions?:array} $cert
     */
    public function evaluateCertificate(array $cert, string $expectedHost): array
    {
        $now = time();
        $notAfter = $cert['validTo_time_t'] ?? null;
        $notBefore = $cert['validFrom_time_t'] ?? null;

        if ($notAfter === null || $notBefore === null) {
            return ['status' => 'fail', 'reason' => 'Certificate dates could not be read.'];
        }
        if ($now < $notBefore || $now > $notAfter) {
            return ['status' => 'fail', 'reason' => 'Certificate is not currently valid (expired or not yet active).'];
        }
        if (!$this->hostnameMatches($expectedHost, $cert)) {
            return ['status' => 'fail', 'reason' => "Certificate does not cover {$expectedHost}."];
        }

        $daysLeft = intdiv($notAfter - $now, 86400);
        if ($daysLeft <= self::EXPIRY_WARN_WINDOW_DAYS) {
            return ['status' => 'warn', 'reason' => "Certificate expires in {$daysLeft} day(s).", 'days_left' => $daysLeft];
        }

        return ['status' => 'pass', 'reason' => "Valid certificate, {$daysLeft} day(s) remaining.", 'days_left' => $daysLeft];
    }

    private function hostnameMatches(string $host, array $cert): bool
    {
        $names = [];
        if (!empty($cert['subject']['CN'])) {
            $names[] = $cert['subject']['CN'];
        }
        $san = $cert['extensions']['subjectAltName'] ?? '';
        foreach (explode(',', $san) as $entry) {
            $entry = trim($entry);
            if (stripos($entry, 'DNS:') === 0) {
                $names[] = substr($entry, 4);
            }
        }
        foreach ($names as $name) {
            if ($this->matchesWildcard($host, $name)) {
                return true;
            }
        }
        return false;
    }

    private function matchesWildcard(string $host, string $pattern): bool
    {
        $host = strtolower($host);
        $pattern = strtolower($pattern);
        if ($pattern === $host) {
            return true;
        }
        if (str_starts_with($pattern, '*.')) {
            $suffix = substr($pattern, 1); // ".example.com"
            return str_ends_with($host, $suffix) && substr_count($host, '.') === substr_count($pattern, '.');
        }
        return false;
    }

    /**
     * @param array<string,string> $headers lower-cased header name => value
     */
    public function scoreHeaders(array $headers): array
    {
        $headers = array_change_key_case($headers, CASE_LOWER);
        $checks = [];

        $hsts = $headers['strict-transport-security'] ?? null;
        if ($hsts === null) {
            $checks['hsts'] = ['status' => 'fail', 'label' => 'Strict-Transport-Security', 'reason' => 'Header missing.'];
        } else {
            preg_match('/max-age=(\d+)/i', $hsts, $m);
            $maxAge = isset($m[1]) ? (int) $m[1] : 0;
            $checks['hsts'] = $maxAge >= self::MIN_HSTS_MAX_AGE
                ? ['status' => 'pass', 'label' => 'Strict-Transport-Security', 'reason' => "max-age={$maxAge}."]
                : ['status' => 'warn', 'label' => 'Strict-Transport-Security', 'reason' => "max-age={$maxAge} is below the recommended ".self::MIN_HSTS_MAX_AGE.'.'];
        }

        $checks['csp'] = isset($headers['content-security-policy'])
            ? ['status' => 'pass', 'label' => 'Content-Security-Policy', 'reason' => 'Header present.']
            : ['status' => 'fail', 'label' => 'Content-Security-Policy', 'reason' => 'Header missing.'];

        $checks['content_type_options'] = (($headers['x-content-type-options'] ?? '') === 'nosniff')
            ? ['status' => 'pass', 'label' => 'X-Content-Type-Options', 'reason' => 'Set to nosniff.']
            : ['status' => 'warn', 'label' => 'X-Content-Type-Options', 'reason' => 'Missing or not set to nosniff.'];

        $frameOpts = strtoupper($headers['x-frame-options'] ?? '');
        $hasFrameCsp = isset($headers['content-security-policy']) && stripos($headers['content-security-policy'], 'frame-ancestors') !== false;
        $checks['frame_options'] = (in_array($frameOpts, ['DENY', 'SAMEORIGIN'], true) || $hasFrameCsp)
            ? ['status' => 'pass', 'label' => 'X-Frame-Options', 'reason' => 'Clickjacking protection present.']
            : ['status' => 'warn', 'label' => 'X-Frame-Options', 'reason' => 'No X-Frame-Options or frame-ancestors CSP found.'];

        $checks['referrer_policy'] = isset($headers['referrer-policy'])
            ? ['status' => 'pass', 'label' => 'Referrer-Policy', 'reason' => 'Header present.']
            : ['status' => 'warn', 'label' => 'Referrer-Policy', 'reason' => 'Header missing.'];

        $weights = ['pass' => 1, 'warn' => 0.5, 'fail' => 0];
        $total = 0;
        foreach ($checks as $c) {
            $total += $weights[$c['status']];
        }
        $score = (int) round(($total / count($checks)) * 100);

        return ['score' => $score, 'checks' => $checks];
    }

    private function checkHttpsRedirect(string $host): array
    {
        try {
            $target = $this->guard->assertPublicTarget("http://{$host}/");
        } catch (\Throwable $e) {
            return ['status' => 'warn', 'reason' => 'Plain-HTTP origin could not be reached to check for a redirect.'];
        }

        $context = stream_context_create(['http' => [
            'method' => 'HEAD', 'timeout' => 6, 'follow_location' => 0, 'ignore_errors' => true,
        ]]);
        $fp = @fopen("http://{$target['ip']}:80/", 'r', false, $context);
        if ($fp === false) {
            return ['status' => 'warn', 'reason' => 'Could not connect over plain HTTP to check for a redirect.'];
        }
        $meta = stream_get_meta_data($fp);
        fclose($fp);
        $headerLine = implode("\n", $meta['wrapper_data'] ?? []);
        $isRedirect = (bool) preg_match('/^HTTP\/\S+\s+30[12378]/mi', $headerLine);
        $locatesHttps = (bool) preg_match('/^Location:\s*https:/mi', $headerLine);

        if ($isRedirect && $locatesHttps) {
            return ['status' => 'pass', 'reason' => 'Plain HTTP redirects to HTTPS.'];
        }
        return ['status' => 'fail', 'reason' => 'Plain HTTP does not redirect to HTTPS.'];
    }

    /** @return array{validFrom_time_t?:int, validTo_time_t?:int, subject?:array, extensions?:array} */
    private function fetchCertificate(string $host, string $ip, int $port): array
    {
        $context = stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'verify_peer' => false, // we read and judge the cert ourselves below
            'verify_peer_name' => false,
            'SNI_enabled' => true,
            'peer_name' => $host,
        ]]);
        $fp = @stream_socket_client(
            "ssl://{$ip}:{$port}",
            $errno, $errstr, 8,
            STREAM_CLIENT_CONNECT,
            $context
        );
        if ($fp === false) {
            throw new RuntimeException("Could not open a TLS connection to {$host}: {$errstr}");
        }
        $params = stream_context_get_params($fp);
        fclose($fp);
        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        if ($cert === null) {
            throw new RuntimeException("No certificate presented by {$host}.");
        }
        return openssl_x509_parse($cert) ?: [];
    }

    /** @return array<string,string> */
    private function fetchHeaders(string $host): array
    {
        $visited = [];
        $url = "https://{$host}/";

        for ($hop = 0; $hop < 5; $hop++) {
            if (in_array($url, $visited, true)) {
                break; // redirect loop guard
            }
            $visited[] = $url;
            $target = $this->guard->assertPublicTarget($url); // re-checked on every hop

            $context = stream_context_create([
                'http' => ['method' => 'HEAD', 'timeout' => 6, 'follow_location' => 0, 'ignore_errors' => true],
                'ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'SNI_enabled' => true, 'peer_name' => $target['host']],
            ]);
            $fp = @fopen("https://{$target['ip']}:{$target['port']}/", 'r', false, $context);
            if ($fp === false) {
                return [];
            }
            $meta = stream_get_meta_data($fp);
            fclose($fp);
            $raw = $meta['wrapper_data'] ?? [];

            $status = 0;
            $headers = [];
            foreach ($raw as $line) {
                if (preg_match('/^HTTP\/\S+\s+(\d+)/', $line, $m)) {
                    $status = (int) $m[1];
                    continue;
                }
                if (strpos($line, ':') !== false) {
                    [$k, $v] = explode(':', $line, 2);
                    $headers[strtolower(trim($k))] = trim($v);
                }
            }

            if (in_array($status, [301, 302, 303, 307, 308], true) && !empty($headers['location'])) {
                $url = $headers['location'];
                continue;
            }
            return $headers;
        }
        return [];
    }
}
