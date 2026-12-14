# Tornevall Networks DNSBL for MediaWiki

Standalone MIT extension for MediaWiki 1.43 and PHP 8.3+. Checks explicit account registration through AuthManager (web and API); does not change login, existing accounts or automatic external account provisioning. Complements ConfirmEdit. Disabled by default. Initial implementation is under review; production release gates have not passed.

Track release acceptance in [#2](https://github.com/Tornevall/mediawiki-dnsbl/issues/2), the [roadmap](ROADMAP.md), and [architecture](docs/architecture.md).

## Installation

Clone this repository into `extensions/TornevallDNSBL`. Add to LocalSettings.php:

```php
wfLoadExtension('TornevallDNSBL');
$wgTornevallDNSBLEnabled = true;
```

The default provider is dnsbl.tornevall.org. Its default mask is 76 (4 phishing, 8 commerce fraud, 64 non-mail abuse). Proxy, Tor, mail-only, anonymous and deprecated flags are informational. Only the three explicitly abuse-related bits are permitted in blockMask; the default is intentionally narrower than the WordPress plugin. Combined bits are evaluated individually.

## Multiple providers

Replace the entire provider list in LocalSettings.php. Use a public display label in name; never use credentials or a keyed DNS zone as the label. Up to four providers are queried sequentially. An empty, invalid or oversized enabled provider list is reported as misconfigured and fails open; the shared footer reflects configuration status while individual lookup errors appear on the private status page. For a provider with documented exact codes use type codes; do not configure a list whose abuse and dynamic ranges cannot be distinguished. Example policy structure using a reserved illustrative zone (replace with an authorized real provider and its documented codes):

```php
$wgTornevallDNSBLProviders = [
    ['name' => 'Tornevall Networks', 'zone' => 'dnsbl.tornevall.org',
        'type' => 'tornevall', 'blockMask' => 76],
    ['name' => 'Example', 'zone' => 'dnsbl.example.org', 'type' => 'codes',
        'abuseCodes' => ['127.0.0.2'], 'policyCodes' => ['127.0.0.10', '127.0.0.11'],
        'infoCodes' => [], 'errorCodes' => []],
];
$wgTornevallDNSBLAllowlist = ['192.0.2.5', '2001:db8::/32'];
$wgTornevallDNSBLTimeoutMs = 750;
```

The codes shown are illustrative of a provider with separate abuse and PBL codes. An explicit policyCodes array is mandatory for generic blocking providers (empty only when the provider documents that it has no policy-range codes). Known Spamhaus PBL codes are protected even if misconfigured. Dynamic/policy codes override overlapping abuse codes; a separate abuse response can still block. Unknown codes, non-loopback answers and 127.255.* error responses never block. For Spamhaus, see its [usage rules](https://www.spamhaus.org/faqs/dnsbl-usage/) and obtain the appropriate authorization before configuring any service. No third-party list is enabled by default.

The Tornevall bitmask is documented in [DNSBL API](https://tools.tornevall.net/docs/dnsbl-api). The [WordPress implementation](https://github.com/Tornevall/tornevall-wp-dnsbl) was a behavior reference; no code was copied.

## Optional commerce-only FraudBL provider

To check the dedicated FraudBL commerce zone on registration, replace the
provider list with the following example. The exact bitmask `8` permits blocking
only for `IP_FRAUDCOMMERCE`, including when the fraud bit is combined with other
flags. A non-fraud listing, an unfamiliar response, or a lookup error from this
provider does not block. This is a read-only DNS lookup; the extension never
publishes fraud listings. Use an authorized resolver under the service terms.

```php
$wgTornevallDNSBLProviders = [
    ['name' => 'FraudBL Commerce', 'zone' => 'ecom.fraudbl.org',
        'type' => 'tornevall', 'blockMask' => 8],
];
```

This example replaces the default provider. Keep its entry as well if you still
want the default phishing and non-mail abuse checks; fraud data can overlap
between the two zones. The extension's default configuration is unchanged.

## DNS, privacy and exceptions

Set `$wgTornevallDNSBLResolver` to a trusted recursive DNS resolver IP (IPv4 or IPv6). On Unix, the default is the first nameserver in /etc/resolv.conf. A missing resolver, timeout, malformed, truncated or aliased response fails open; this transport intentionally does not follow CNAMEs or retry over TCP. UDP port 53 must be reachable. Per-provider read timeout is clamped to 100–2000 ms; default worst-case read wait for four providers is 3 seconds. No public resolver is hardcoded. Use a resolver appropriate to each DNSBL's terms.

MediaWiki supplies the request IP; configure trusted proxies at the server/MediaWiki level. IPv4 and IPv6 are supported, including IPv4-mapped IPv6. Private/reserved addresses and configured IP/CIDR exceptions are not queried. The dnsbl-bypass right is granted to sysop by default. DNS errors do not override other site rules. A separate verified abuse listing may still block even if another provider fails.

The footer links to Special:DNSBLStatus, which shows only the current request IP, provider responses and effective registration outcome. The page disables client and CDN caching and indexing. Ensure any reverse proxy/CDN honors no-store and never overrides it for this special page. The internal WAN cache holds answers for 60 seconds (errors 15 seconds), keyed by a secret-key HMAC; no shared page/parser cache stores personal results. If SecretKey is empty, the extension does not cache. DNS queries necessarily disclose the queried IP to the configured resolver and potentially the DNSBL provider. Operational warnings contain no IP or query names.

## Verification

Run `php tests/service.php` (includes the policy/resolver suite and isolated MediaWiki service doubles) and PHP lint. Before enabling on production, verify MediaWiki boot, web and API registration with controlled fixtures and no real accounts, ConfirmEdit coexistence, and actual status-page headers through the reverse proxy. Test your selected providers with their documented test addresses; the regression suite does not contact live providers.

## Rollout and rollback

Use a pinned independent clone or submodule, not a copy of the source into a site's history. Start with protection disabled, verify the status page and isolated registration fixtures, then enable only the reviewed provider policy. Roll back by setting `$wgTornevallDNSBLEnabled = false`; remove the extension load line if needed. Keep existing CAPTCHA configuration, spam filters and account throttling unchanged. ConfirmEdit/Turnstile configuration (including disabling incomplete keys without fallback) is the responsibility of the consuming site; this extension does not alter it.
