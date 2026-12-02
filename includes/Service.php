<?php
declare(strict_types=1);

namespace MediaWiki\Extension\TornevallDNSBL;

use MediaWiki\Config\Config;
use MediaWiki\MediaWikiServices;
use MediaWiki\Logger\LoggerFactory;

final class Service {
    public static function active(Config $config): bool {
        return (bool)$config->get('TornevallDNSBLEnabled') &&
            count((array)$config->get('TornevallDNSBLProviders')) > 0;
    }

    public static function inspect(Config $config, string $ip, bool $bypass = false): array {
        $ip = Policy::normalizeIp($ip);
        if (!self::active($config)) {
            return ['state' => 'disabled', 'blocked' => false, 'rows' => []];
        }
        if ($ip === null) {
            return ['state' => 'error', 'blocked' => false, 'rows' => []];
        }
        foreach ((array)$config->get('TornevallDNSBLAllowlist') as $range) {
            if (is_string($range) && Policy::matches($ip, $range)) {
                $bypass = true;
            }
        }
        if ($bypass || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return ['state' => 'exempt', 'blocked' => false, 'rows' => []];
        }
        $server = (string)$config->get('TornevallDNSBLResolver');
        if ($server === '') {
            $server = Resolver::systemServer();
        }
        $cache = MediaWikiServices::getInstance()->getMainWANObjectCache();
        $secret = (string)$config->get('SecretKey');
        $rows = [];
        $blocked = false;
        $error = false;
        $providers = (array)$config->get('TornevallDNSBLProviders');
        foreach (array_slice($providers, 0, 4) as $provider) {
            $provider = is_array($provider) ? $provider : [];
            $zone = strtolower((string)($provider['zone'] ?? ''));
            $name = (string)($provider['name'] ?? ('DNSBL #' . (count($rows) + 1)));
            $answers = null;
            $valid = Policy::zone($zone) && in_array($provider['type'] ?? '', ['tornevall', 'codes'], true);
            // Tornevall bitmask semantics are only known for documented Tornevall zones.
            if (($provider['type'] ?? '') === 'tornevall' &&
                !in_array($zone, ['dnsbl.tornevall.org', 'opm.tornevall.org', 'bl.fraudbl.org', 'ecom.fraudbl.org'], true)) {
                $valid = false;
            }
            if ($valid) {
                $key = $cache->makeKey('tornevall-dnsbl', 'a', hash_hmac('sha256', $server . '|' . $zone . '|' . $ip, $secret));
                $cached = $secret !== '' ? $cache->get($key) : false;
                if (is_array($cached)) {
                    $answers = $cached['answers'];
                } else {
                    $answers = Resolver::query(Policy::reverse($ip) . '.' . $zone, $server,
                        (int)$config->get('TornevallDNSBLTimeoutMs'));
                    if ($secret !== '') {
                        $cache->set($key, ['answers' => $answers], $answers === null ? 15 : 60);
                    }
                }
            }
            $row = Policy::classify($provider, $answers);
            if (in_array($row['state'], ['error', 'unknown'], true)) {
                // No visitor IP, DNS query or provider credentials in operational logs.
                LoggerFactory::getInstance('TornevallDNSBL')->warning('DNSBL lookup or configuration error');
                $error = true;
            }
            $rows[] = ['name' => $name] + $row;
            $blocked = $blocked || $row['blocked'];
        }
        if (count($providers) > 4) {
            $error = true;
            LoggerFactory::getInstance('TornevallDNSBL')->warning('DNSBL provider limit exceeded');
        }
        return ['state' => $blocked ? 'blocked' : ($error ? 'error' : 'active'), 'blocked' => $blocked, 'rows' => $rows];
    }
}
