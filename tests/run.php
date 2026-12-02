<?php
declare(strict_types=1);

require __DIR__ . '/../includes/Policy.php';
require __DIR__ . '/../includes/Resolver.php';

use MediaWiki\Extension\TornevallDNSBL\Policy;
use MediaWiki\Extension\TornevallDNSBL\Resolver;

function check(bool $ok, string $name): void {
    if (!$ok) {
        throw new RuntimeException($name);
    }
    echo "PASS: $name\n";
}
$t = ['type' => 'tornevall', 'blockMask' => 255];
$g = ['type' => 'codes', 'abuseCodes' => ['127.0.0.2', '127.0.0.10', '127.255.255.254'],
    'policyCodes' => ['127.0.0.10', '127.0.0.11']];
check(Policy::reverse('1.2.3.4') === '4.3.2.1', 'IPv4 reversal');
check(Policy::reverse('2001:db8::1') === '1.' . str_repeat('0.', 23) . '8.b.d.0.1.0.0.2', 'IPv6 reversal');
check(Policy::reverse('::ffff:1.2.3.4') === '4.3.2.1', 'mapped IPv4');
check(Policy::reverse('bad') === null, 'invalid IP');
check(Policy::matches('1.2.3.4', '1.2.3.0/24') && !Policy::matches('1.2.4.4', '1.2.3.0/24'), 'IPv4 CIDR');
check(Policy::matches('2001:db8::1', '2001:db8::/32') && !Policy::matches('2001:db9::1', '2001:db8::/32'), 'IPv6 CIDR');
check(!Policy::matches('1.2.3.4', '1.2.3.0/-1'), 'invalid CIDR');
check(!Policy::classify($t, ['127.0.0.1', '127.0.0.2', '127.0.0.128'])['blocked'], 'deprecated and informational bits');
check(Policy::classify($t, ['127.0.0.65'])['blocked'], 'combined abuse and deprecated bit');
check(Policy::classify($t, ['127.0.0.4'])['blocked'], 'phishing');
check(!Policy::classify($t, ['127.0.1.64'])['blocked'], 'wrong prefix');
check(!Policy::classify($g, ['127.0.0.10', '127.0.0.11'])['blocked'], 'dynamic only');
check(Policy::classify($g, ['127.0.0.10', '127.0.0.2'])['blocked'], 'dynamic plus independent abuse');
check(!Policy::classify($g, ['127.255.255.254'])['blocked'], 'provider error never blocks');
check(Policy::classify($g, ['127.0.0.64'])['state'] === 'unknown', 'provider-specific codes');
check(Policy::classify($g, null)['state'] === 'error', 'failure');
check(Policy::classify($g, [])['state'] === 'clear', 'negative response');
check(!Policy::classify(['type' => 'codes', 'abuseCodes' => ['127.0.0.2']], ['127.0.0.2'])['blocked'], 'unclassified provider cannot block');
check(!Policy::classify(['type' => 'codes', 'zone' => 'zen.spamhaus.org', 'policyCodes' => [], 'abuseCodes' => ['127.0.0.10']], ['127.0.0.10'])['blocked'], 'known Spamhaus PBL code cannot block');
$q = Resolver::question('4.3.2.1.example.org');
$header = static fn(int $flags, int $n): string => pack('nnnnnn', 123, $flags, 1, $n, 0, 0) . $q;
$rr = "\xc0\x0c" . pack('nnNn', 1, 1, 60, 4) . inet_pton('127.0.0.64');
check(Resolver::parse($header(0x8180, 1) . $rr, 123, $q) === ['127.0.0.64'], 'DNS positive');
check(Resolver::parse($header(0x8183, 0), 123, $q) === [], 'NXDOMAIN');
check(Resolver::parse($header(0x8182, 0), 123, $q) === null, 'SERVFAIL');
check(Resolver::parse($header(0x8380, 1) . $rr, 123, $q) === null, 'truncation');
check(Resolver::parse($header(0x8180, 1) . $rr, 124, $q) === null, 'transaction mismatch');
check(Resolver::parse($header(0x8180, 1) . substr($rr, 0, -1), 123, $q) === null, 'malformed answer');
