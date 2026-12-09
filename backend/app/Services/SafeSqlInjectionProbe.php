<?php

namespace App\\Services;

use InvalidArgumentException;
use RuntimeException;

/**
 * Bounded, non-destructive SQL injection indicator check.
 *
 * Sends one baseline GET and at most five single-quote variants to existing
 * query parameters. It does not enumerate schemas, extract rows, authenticate,
 * submit forms, follow redirects, or modify server-side data.
 */
class SafeSqlInjectionProbe
{
    private const MAX_PARAMETERS = 5;
    private const MAX_BODY_BYTES = 262144;

    public function __construct(private SsrfGuard $guard)
    {
    }

    public function assess(string $url): array
    {
        $parts = parse_url($url);
        if ($parts === false || strtolower($parts['scheme'] ?? '') !== 'https'
            || empty($parts['host']) || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['fragment'])) {
            throw new InvalidArgumentException('Provide a clean HTTPS URL without credentials or a fragment.');
        }

        $query = [];
        parse_str($parts['query'] ?? '', $query);
        if ($query === []) {
            throw new InvalidArgumentException('The URL must contain at least one query parameter to test.');
        }

        $parameters = array_slice(array_keys($query), 0, self::MAX_PARAMETERS);
        $baseline = $this->request($url);
        $findings = [];

        foreach ($parameters as $name) {
            $mutated = $query;
            $mutated[$name] = (is_scalar($mutated[$name]) ? (string) $mutated[$name] : '') . "'";
            $probeUrl = $this->withQuery($parts, $mutated);
            $probe = $this->request($probeUrl);

            $errors = $this->databaseErrors($probe['body']);
            $changed = $probe['status'] !== $baseline['status']
                || abs(strlen($probe['body']) - strlen($baseline['body'])) > 128;

            $findings[] = [
                'parameter' => (string) $name,
                'status' => $errors !== [] ? 'warn' : 'info',
                'signal' => $errors !== [] ? 'database_error_signature' : ($changed ? 'response_changed' : 'no_obvious_signal'),
                'database_error_signatures' => $errors,
                'baseline_http_status' => $baseline['status'],
                'probe_http_status' => $probe['status'],
                'response_changed' => $changed,
                'recommendation' => 'Use parameterized queries and server-side input validation; manually verify any reported signal in an authorized test environment.',
            ];
        }

        $flagged = count(array_filter($findings, fn ($f) => $f['status'] === 'warn'));
        return [
            'target' => $parts['host'],
            'profile' => 'safe_sql_injection_probe',
            'request_policy' => [
                'method' => 'GET',
                'requests' => 1 + count($findings),
                'parameter_limit' => self::MAX_PARAMETERS,
                'redirects_followed' => false,
                'data_extraction' => false,
                'state_changing_requests' => false,
            ],
            'summary' => [
                'status' => $flagged > 0 ? 'warn' : 'info',
                'parameters_tested' => count($findings),
                'database_error_signals' => $flagged,
            ],
            'findings' => $findings,
            'limitations' => [
                'This is a low-impact indicator check, not proof that a parameter is exploitable.',
                'No boolean/time-based exploitation, authentication, schema enumeration, or data extraction is performed.',
            ],
        ];
    }

    private function withQuery(array $parts, array $query): string
    {
        $host = $parts['host'];
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        $path = $parts['path'] ?? '/';
        return 'https://' . $host . $port . $path . '?' . http_build_query($query);
    }

    private function request(string $url): array
    {
        $target = $this->guard->assertPublicTarget($url);
        if ($target['port'] !== 443) {
            throw new InvalidArgumentException('Only HTTPS port 443 is supported.');
        }

        $parts = parse_url($url);
        $path = ($parts['path'] ?? '/') . (isset($parts['query']) ? '?' . $parts['query'] : '');
        $ip = filter_var($target['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)
            ? '[' . $target['ip'] . ']' : $target['ip'];
        $context = stream_context_create([
            'http' => [
                'method' => 'GET',
                'header' => "Host: {$target['host']}\r\nAccept: text/html,application/json;q=0.9,*/*;q=0.1\r\nConnection: close",
                'timeout' => 5,
                'follow_location' => 0,
                'max_redirects' => 0,
                'ignore_errors' => true,
                'protocol_version' => 1.1,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'peer_name' => $target['host'],
                'SNI_enabled' => true,
            ],
        ]);

        $stream = @fopen('https://' . $ip . ':443' . $path, 'r', false, $context);
        if ($stream === false) {
            throw new RuntimeException('Target did not return an HTTPS response.');
        }
        $body = stream_get_contents($stream, self::MAX_BODY_BYTES);
        $meta = stream_get_meta_data($stream);
        fclose($stream);

        $status = 0;
        foreach (($meta['wrapper_data'] ?? []) as $header) {
            if (preg_match('/^HTTP\\/\\S+\\s+(\\d+)/i', $header, $m)) {
                $status = (int) $m[1];
            }
        }

        return ['status' => $status, 'body' => is_string($body) ? $body : ''];
    }

    private function databaseErrors(string $body): array
    {
        $patterns = [
            'SQL syntax error' => '/SQL syntax.*(error|near)|syntax error at or near/i',
            'MySQL error' => '/mysql_fetch|mysqli?\\.sql\\.|You have an error in your SQL syntax/i',
            'PostgreSQL error' => '/pg_query\\(\\)|PostgreSQL.*ERROR|unterminated quoted string/i',
            'SQLite error' => '/SQLite3?::|sqlite3?\\.OperationalError|near \".*\": syntax error/i',
            'Microsoft SQL Server error' => '/Microsoft SQL Server.*(error|driver)|\\[SQL Server\\]/i',
            'Oracle database error' => '/ORA-\\d{5}/i',
        ];

        $matches = [];
        foreach ($patterns as $label => $pattern) {
            if (preg_match($pattern, $body)) $matches[] = $label;
        }
        return $matches;
    }
}
