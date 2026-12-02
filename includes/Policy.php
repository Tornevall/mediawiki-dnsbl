<?php
declare(strict_types=1);

namespace MediaWiki\Extension\TornevallDNSBL;

final class Policy {
    public const ABUSE_MASK = 4 | 8 | 64;
    public const FLAGS = [
        1 => 'FREE_SLOT_1_PREVIOUSLY_REPORTED', 2 => 'IP_CONFIRMED',
        4 => 'IP_PHISHING', 8 => 'IP_FRAUDCOMMERCE', 16 => 'IP_MAILSERVER_SPAM',
        32 => 'IP_SECOND_EXIT', 64 => 'IP_ABUSE_NO_SMTP', 128 => 'IP_ANONYMOUS',
    ];

    public static function normalizeIp(string $ip): ?string {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return null;
        }
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $packed = substr($packed, 12);
        }
        return inet_ntop($packed);
    }

    public static function reverse(string $ip): ?string {
        $ip = self::normalizeIp($ip);
        if ($ip === null) {
            return null;
        }
        $packed = inet_pton($ip);
        return strlen($packed) === 4
            ? implode('.', array_reverse(explode('.', $ip)))
            : implode('.', array_reverse(str_split(bin2hex($packed))));
    }

    public static function matches(string $ip, string $range): bool {
        $parts = explode('/', $range);
        if (count($parts) > 2 || ($network = self::normalizeIp($parts[0])) === null ||
            ($ip = self::normalizeIp($ip)) === null) {
            return false;
        }
        $a = inet_pton($ip);
        $b = inet_pton($network);
        $max = strlen($b) * 8;
        if (strlen($a) !== strlen($b) || (isset($parts[1]) && !ctype_digit($parts[1]))) {
            return false;
        }
        $bits = isset($parts[1]) ? (int)$parts[1] : $max;
        if ($bits > $max) {
            return false;
        }
        $bytes = intdiv($bits, 8);
        $tail = $bits % 8;
        return substr($a, 0, $bytes) === substr($b, 0, $bytes) &&
            (!$tail || ((ord($a[$bytes]) ^ ord($b[$bytes])) & (255 << (8 - $tail))) === 0);
    }

    public static function zone(string $zone): bool {
        return strlen($zone) <= 180 && preg_match(
            '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iD',
            $zone
        ) === 1;
    }

    // Only explicit abuse codes qualify. Generic lists must classify dynamic/policy and error codes separately.
    public static function classify(array $provider, ?array $answers): array {
        if ($answers === null) {
            return ['state' => 'error', 'codes' => [], 'blocked' => false, 'flags' => []];
        }
        $blocked = false;
        $states = [];
        $flags = [];
        $codes = [];
        foreach ($answers as $code) {
            if (!is_string($code) || !filter_var($code, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
                !str_starts_with($code, '127.') || str_starts_with($code, '127.255.')) {
                $states[] = 'error';
                continue;
            }
            $codes[] = $code;
            $state = 'unknown';
            if (($provider['type'] ?? '') === 'tornevall') {
                if (str_starts_with($code, '127.0.0.')) {
                    $mask = (int)substr($code, 8);
                    foreach (self::FLAGS as $bit => $name) {
                        if ($mask & $bit) {
                            $flags[$name] = $name;
                        }
                    }
                    if ($mask & ((int)($provider['blockMask'] ?? self::ABUSE_MASK) & self::ABUSE_MASK)) {
                        $state = 'blocked';
                    } elseif ($mask > 0) {
                        $state = 'listed';
                    }
                }
            } elseif (($provider['type'] ?? '') === 'codes') {
                if (in_array($code, (array)($provider['errorCodes'] ?? []), true)) {
                    $state = 'error';
                } elseif (in_array($code, (array)($provider['policyCodes'] ?? []), true) ||
                    (preg_match('/(?:^|\.)(?:spamhaus\.org|dq\.spamhaus\.net)$/D', strtolower((string)($provider['zone'] ?? ''))) &&
                        in_array($code, ['127.0.0.10', '127.0.0.11'], true))) {
                    $state = 'policy';
                } elseif (isset($provider['policyCodes']) && is_array($provider['policyCodes']) &&
                    in_array($code, (array)($provider['abuseCodes'] ?? []), true)) {
                    $state = 'blocked';
                } elseif (in_array($code, (array)($provider['infoCodes'] ?? []), true)) {
                    $state = 'listed';
                }
            }
            $states[] = $state;
            $blocked = $blocked || $state === 'blocked';
        }
        $state = 'clear';
        foreach (['blocked', 'error', 'unknown', 'listed', 'policy'] as $candidate) {
            if (in_array($candidate, $states, true)) {
                $state = $candidate;
                break;
            }
        }
        return ['state' => $state, 'codes' => array_values(array_unique($codes)), 'blocked' => $blocked,
            'flags' => array_values($flags)];
    }
}
