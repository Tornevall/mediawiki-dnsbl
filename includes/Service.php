<?php
declare(strict_types=1);

namespace MediaWiki\Extension\TornevallDNSBL;

use MediaWiki\Config\Config;
use MediaWiki\MediaWikiServices;
use MediaWiki\Logger\LoggerFactory;

final class Service {
    public static function configurationState(Config $config): string {
        if (!$config->get('TornevallDNSBLEnabled')) {
            return 'disabled';
        }
        $providers = $config->get('TornevallDNSBLProviders');
        if (!is_array($providers) || !$providers || count($providers) > 4) {
            return 'misconfigured';
        }
        foreach ($providers as $provider) {
            if (!self::validProvider($provider)) {
                return 'misconfigured';
            }
        }
        return 'active';
    }

    private static function validProvider($provider): bool {
        if (!is_array($provider) || !is_string($provider['zone'] ?? null) ||
            !Policy::zone($provider['zone'])) {
            return false;
        }
        if (($provider['type'] ?? '') === 'tornevall') {
            return in_array(strtolower($provider['zone']),
                ['dnsbl.tornevall.org', 'opm.tornevall.org', 'bl.fraudbl.org', 'ecom.fraudbl.org'], true);
        }
        return ($provider['type'] ?? '') === 'codes' &&
            is_array($provider['policyCodes'] ?? null) && is_array($provider['abuseCodes'] ?? null);
    }

    public static function inspect(Config $config, string $ip, bool $bypass = false, ?callable $lookup = null): array {
        $ip = Policy::normalizeIp($ip);
        $state = self::configurationState($config);
        if ($state !== 'active') {
            return ['state' => $state, 'blocked' => false, 'rows' => []];
        }
        $lookup ??= [Resolver::class, 'query'];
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
            $key = $cache->makeKey('tornevall-dnsbl', 'a-v1', hash_hmac('sha256', $server . '|' . $zone . '|' . $ip, $secret));
            $cached = $secret !== '' ? $cache->get($key) : false;
            if (is_array($cached) && array_key_exists('answers', $cached)) {
                $answers = $cached['answers'];
            } else {
                $answers = $lookup(Policy::reverse($ip) . '.' . $zone, $server,
                    (int)$config->get('TornevallDNSBLTimeoutMs'));
                if ($secret !== '') {
                    $cache->set($key, ['answers' => $answers], $answers === null ? 15 : 60);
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
        return ['state' => $blocked ? 'blocked' : ($error ? 'error' : 'active'), 'blocked' => $blocked, 'rows' => $rows];
    }
}
