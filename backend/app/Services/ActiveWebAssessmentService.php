<?php

namespace App\Services;

use RuntimeException;

/**
 * Low-impact active web configuration checks.
 *
 * Requests are limited to HEAD and OPTIONS against a DNS-verified,
 * account-owned public domain. Redirects are not followed. No credentials,
 * exploit payloads, writes, brute force, port sweeps, or destructive tests.
 */
class ActiveWebAssessmentService
{
    public function __construct(private SsrfGuard $guard)
    {
    }

    public function assess(string $domain): array
    {
        $root = $this->request($domain, '/', 'HEAD');
        $options = $this->request($domain, '/', 'OPTIONS', [
            'Origin: https://hackx-audit.invalid',
            'Access-Control-Request-Method: GET',
            'Access-Control-Request-Headers: content-type, authorization',
        ]);

        $headers = $root['headers'];
        $checks = [];

        $checks['cors'] = $this->checkCors($options['headers']);
        $checks['http_methods'] = $this->checkMethods($options['headers']['allow'] ?? '');
        $checks['cookies'] = $this->checkCookies($headers['set-cookie'] ?? []);
        $checks['security_headers'] = $this->checkSecurityHeaders($headers);

        $publicFiles = [];
        foreach ([
            '/.well-known/security.txt',
            '/security.txt',
            '/robots.txt',
            '/sitemap.xml',
        ] as $path) {
            $response = $this->request($domain, $path, 'HEAD');
            $publicFiles[$path] = [
                'status_code' => $response['status'],
                'present' => $response['status'] >= 200 && $response['status'] < 400,
            ];
        }

        $flatStatuses = [];
        foreach ($checks as $check) {
            if (isset($check['status'])) {
                $flatStatuses[] = $check['status'];
            } else {
                foreach ($check as $item) {
                    if (isset($item['status'])) $flatStatuses[] = $item['status'];
                }
            }
        }

        $status = in_array('fail', $flatStatuses, true) ? 'fail'
            : (in_array('warn', $flatStatuses, true) ? 'warn' : 'pass');

        return [
            'target' => $domain,
            'profile' => 'safe_active_web_baseline',
            'request_policy' => [
                'methods' => ['HEAD', 'OPTIONS'],
                'redirects_followed' => false,
                'destructive_tests' => false,
            ],
            'summary' => [
                'status' => $status,
                'checks_count' => count($flatStatuses),
                'findings_count' => count(array_filter($flatStatuses, fn ($s) => in_array($s, ['warn', 'fail'], true))),
            ],
            'checks' => $checks,
            'public_files' => $publicFiles,
            'http' => [
                'head_status' => $root['status'],
                'options_status' => $options['status'],
            ],
        ];
    }

    private function checkCors(array $headers): array
    {
        $allowOrigin = $headers['access-control-allow-origin'] ?? '';
        $allowCredentials = strtolower($headers['access-control-allow-credentials'] ?? '') === 'true';

        if ($allowOrigin === '*' && $allowCredentials) {
            return ['status' => 'warn', 'label' => 'CORS policy', 'reason' => 'Wildcard origin and credential allowance were both returned. Browsers reject this combination, but review the server policy.'];
        }
        if ($allowOrigin === '*') {
            return ['status' => 'warn', 'label' => 'CORS policy', 'reason' => 'The response allows any origin. Review whether public cross-origin access is intended.'];
        }
        if ($allowOrigin === 'https://hackx-audit.invalid' && $allowCredentials) {
            return ['status' => 'warn', 'label' => 'CORS policy', 'reason' => 'The server reflects the test origin while allowing credentials; review origin validation.'];
        }
        return ['status' => 'pass', 'label' => 'CORS policy', 'reason' => 'No broad wildcard/credential combination was observed in this preflight response.'];
    }

    private function checkMethods(string $allow): array
    {
        $methods = array_values(array_filter(array_map('trim', explode(',', strtoupper($allow)))));
        $dangerous = array_values(array_intersect($methods, ['TRACE', 'CONNECT', 'PUT', 'DELETE']));

        if (in_array('TRACE', $methods, true) || in_array('CONNECT', $methods, true)) {
            return ['status' => 'warn', 'label' => 'HTTP methods', 'reason' => 'The Allow header advertises TRACE or CONNECT. Disable methods that are not required.', 'methods' => $methods];
        }
        if ($dangerous !== []) {
            return ['status' => 'warn', 'label' => 'HTTP methods', 'reason' => 'State-changing methods are advertised. Confirm that they are required and protected.', 'methods' => $methods];
        }
        if ($allow === '') {
            return ['status' => 'info', 'label' => 'HTTP methods', 'reason' => 'The server did not disclose an Allow header to this OPTIONS request.'];
        }
        return ['status' => 'pass', 'label' => 'HTTP methods', 'reason' => 'No unusual methods were advertised.', 'methods' => $methods];
    }

    private function checkCookies(array $setCookies): array
    {
        if ($setCookies === []) {
            return ['status' => 'info', 'label' => 'Cookie security', 'reason' => 'No cookies were set on the HEAD response, so cookie attributes could not be assessed.'];
        }

        $issues = [];
        foreach ($setCookies as $cookie) {
            $lower = strtolower($cookie);
            $name = trim(strtok($cookie, '=') ?: 'cookie');
            $missing = [];
            if (!str_contains($lower, '; secure')) $missing[] = 'Secure';
            if (!str_contains($lower, '; httponly')) $missing[] = 'HttpOnly';
            if (!preg_match('/;\s*samesite=(lax|strict|none)/i', $cookie)) $missing[] = 'SameSite';
            if ($missing !== []) $issues[] = $name . ': missing ' . implode(', ', $missing);
        }

        return $issues === []
            ? ['status' => 'pass', 'label' => 'Cookie security', 'reason' => 'Observed cookies include Secure, HttpOnly and SameSite attributes.']
            : ['status' => 'warn', 'label' => 'Cookie security', 'reason' => implode('; ', $issues)];
    }

    private function checkSecurityHeaders(array $headers): array
    {
        $expected = [
            'strict-transport-security' => 'HSTS',
            'content-security-policy' => 'Content Security Policy',
            'x-content-type-options' => 'X-Content-Type-Options',
            'referrer-policy' => 'Referrer Policy',
        ];
        $checks = [];
        foreach ($expected as $key => $label) {
            $checks[$key] = isset($headers[$key])
                ? ['status' => 'pass', 'label' => $label, 'reason' => 'Header present.']
                : ['status' => 'warn', 'label' => $label, 'reason' => 'Header missing from the root HEAD response.'];
        }
        return $checks;
    }

    private function request(string $domain, string $path, string $method, array $extraHeaders = []): array
    {
        $target = $this->guard->assertPublicTarget('https://' . $domain . $path);
        $ip = filter_var($target['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)
            ? '[' . $target['ip'] . ']'
            : $target['ip'];
        $url = 'https://' . $ip . ':' . $target['port'] . $path;

        $headers = array_merge(['Host: ' . $target['host'], 'Connection: close'], $extraHeaders);
        $context = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headers),
                'timeout' => 2,
                'follow_location' => 0,
                'ignore_errors' => true,
                'max_redirects' => 0,
                'protocol_version' => 1.1,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'peer_name' => $target['host'],
                'SNI_enabled' => true,
            ],
        ]);

        $body = @file_get_contents($url, false, $context);
        $rawHeaders = $http_response_header ?? [];
        if ($body === false && $rawHeaders === []) {
            throw new RuntimeException('The target did not return an HTTP response to the ' . $method . ' request.');
        }

        $status = 0;
        $parsed = [];
        foreach ($rawHeaders as $line) {
            if (preg_match('/^HTTP\/\S+\s+(\d+)/i', $line, $match)) {
                $status = (int) $match[1];
                $parsed = [];
                continue;
            }
            if (str_contains($line, ':')) {
                [$name, $value] = explode(':', $line, 2);
                $name = strtolower(trim($name));
                $value = trim($value);
                if ($name === 'set-cookie') $parsed[$name][] = $value;
                else $parsed[$name] = $value;
            }
        }

        return ['status' => $status, 'headers' => $parsed];
    }
}
