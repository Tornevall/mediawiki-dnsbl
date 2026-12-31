<?php
declare(strict_types=1);

// Isolated service contract test. These doubles do not boot MediaWiki.
namespace MediaWiki\Config {
    class Config {
        public function __construct(public array $values) {}
        public function get(string $key) { return $this->values[$key]; }
    }
}
namespace MediaWiki {
    class FakeCache {
        public array $data = [];
        public array $ttl = [];
        public function makeKey(...$parts): string { return implode(':', $parts); }
        public function get($key) { return $this->data[$key] ?? false; }
        public function set($key, $value, $ttl): void {
            $this->data[$key] = $value;
            $this->ttl[$key] = $ttl;
        }
    }
    class MediaWikiServices {
        public static FakeCache $cache;
        public static function getInstance(): self { return new self(); }
        public function getMainWANObjectCache(): FakeCache { return self::$cache; }
    }
}
namespace MediaWiki\Logger {
    class LoggerFactory {
        public static array $warnings = [];
        public static function getInstance($channel): self { return new self(); }
        public function warning($message): void { self::$warnings[] = $message; }
    }
}
namespace {
    require __DIR__ . '/run.php';
    require __DIR__ . '/../includes/Service.php';
    use MediaWiki\Config\Config;
    use MediaWiki\MediaWikiServices;
    use MediaWiki\FakeCache;
    use MediaWiki\Extension\TornevallDNSBL\Service;

    MediaWikiServices::$cache = new FakeCache();
    $values = [
        'TornevallDNSBLEnabled' => true,
        'TornevallDNSBLProviders' => [
            ['name' => 'Tornevall', 'zone' => 'dnsbl.tornevall.org', 'type' => 'tornevall'],
            ['name' => 'Generic', 'zone' => 'dnsbl.example.org', 'type' => 'codes',
                'policyCodes' => ['127.0.0.10'], 'abuseCodes' => ['127.0.0.2']],
        ],
        'TornevallDNSBLResolver' => '192.0.2.1',
        'TornevallDNSBLTimeoutMs' => 750,
        'TornevallDNSBLAllowlist' => [],
        'SecretKey' => 'test-only-key',
    ];
    $config = new Config($values);
    $calls = [];
    $lookup = static function ($name, $server, $timeout) use (&$calls) {
        $calls[] = [$name, $server, $timeout];
        if (str_starts_with($name, '4.3.2.1.')) {
            return str_ends_with($name, 'dnsbl.tornevall.org') ? ['127.0.0.64'] : ['127.0.0.10'];
        }
        if (str_starts_with($name, '5.3.2.1.')) {
            return str_ends_with($name, 'dnsbl.tornevall.org') ? null : ['127.0.0.10'];
        }
        return [];
    };
    $a = Service::inspect($config, '1.2.3.4', false, $lookup);
    check($a['blocked'] && count($a['rows']) === 2 && $a['rows'][1]['state'] === 'policy', 'mixed providers preserve independent abuse');
    check(count($calls) === 2 && $calls[0] === ['4.3.2.1.dnsbl.tornevall.org', '192.0.2.1', 750], 'configured resolver and timeout');
    check(Service::inspect($config, '1.2.3.4', false, $lookup) === $a && count($calls) === 2, 'cache reuse');
    $b = Service::inspect($config, '1.2.3.5', false, $lookup);
    check(!$b['blocked'] && $b['state'] === 'error' && count($calls) === 4, 'second client isolated and fails open');
    check(in_array(15, MediaWikiServices::$cache->ttl, true) && in_array(60, MediaWikiServices::$cache->ttl, true), 'positive and error TTLs');
    check(Service::inspect($config, '1.2.3.4', true, $lookup)['state'] === 'exempt', 'explicit permission bypass');
    $config->values['TornevallDNSBLAllowlist'] = ['1.2.3.0/24'];
    check(Service::inspect($config, '1.2.3.4', false, $lookup)['state'] === 'exempt' && count($calls) === 4, 'allowlist bypass before lookup');
    check(Service::inspect($config, '192.168.1.1', false, $lookup)['state'] === 'exempt', 'private IP not queried');
    $config->values['TornevallDNSBLEnabled'] = false;
    check(Service::inspect($config, '1.2.3.4', false, $lookup)['state'] === 'disabled', 'disabled configuration');
    $config->values['TornevallDNSBLEnabled'] = true;
    $config->values['TornevallDNSBLProviders'] = [];
    check(Service::inspect($config, '1.2.3.4', false, $lookup)['state'] === 'misconfigured', 'empty enabled configuration');
    $config->values['TornevallDNSBLProviders'] = [['zone' => 'bad', 'type' => 'codes']];
    check(Service::configurationState($config) === 'misconfigured' && count($calls) === 4, 'invalid provider not queried');
    $config->values = $values;
    $config->values['TornevallDNSBLProviders'][0]['blockMask'] = 0;
    check(!Service::inspect($config, '1.2.3.4', false, $lookup)['blocked'] && count($calls) === 4, 'policy recomputed on cached raw DNS answers');
    $config->values['TornevallDNSBLResolver'] = '192.0.2.2';
    Service::inspect($config, '1.2.3.4', false, $lookup);
    check(count($calls) === 6, 'changed resolver invalidates lookup cache');

    $config = new Config(array_replace($values, [
        'TornevallDNSBLProviders' => [
            ['name' => 'FraudBL Commerce', 'zone' => 'ecom.fraudbl.org',
                'type' => 'tornevall', 'blockMask' => 8],
        ],
        'SecretKey' => '',
    ]));
    check(Service::configurationState($config) === 'active', 'commerce zone accepted');
    $cases = [
        [[], 'clear', false],
        [['127.0.0.8'], 'blocked', true],
        [['127.0.0.72'], 'blocked', true],
        [['127.0.0.64'], 'listed', false],
        [['127.0.0.32'], 'listed', false],
        [['127.1.0.8'], 'unknown', false],
        [null, 'error', false],
    ];
    foreach ($cases as $index => [$answers, $expectedState, $expectedBlocked]) {
        $result = Service::inspect($config, '1.2.3.4', false,
            static function ($name, $server) use ($answers) {
                check($name === '4.3.2.1.ecom.fraudbl.org' && $server === '192.0.2.1',
                    'commerce provider receives the reversed lookup via the configured resolver');
                return $answers;
            });
        check($result['blocked'] === $expectedBlocked && $result['rows'][0]['state'] === $expectedState,
            'commerce-only provider classification case ' . $index);
    }
}
