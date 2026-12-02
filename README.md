# Tornevall Networks DNSBL for MediaWiki

A planned standalone MediaWiki extension for registration protection using
multiple DNSBL providers, with visible protection status and private own-IP
diagnostics.

**Status: planning and architecture. No executable extension is implemented yet.**
This repository currently provides requirements, development instructions and a
tracked implementation backlog. It does not yet contain `extension.json`, a DNS
resolver, registration enforcement or the status UI, and cannot be enabled as a
working extension. The initial compatibility target is MediaWiki 1.43 / PHP 8.3.

## Planned behavior

- Support Tornevall Networks and other explicitly configured DNSBL providers.
- Interpret each provider's documented response codes and bit flags separately.
- **Never block solely because an IP is listed as dynamic, dial-up or PBL.**
- Apply the same registration policy through MediaWiki's web and API flows.
- Clearly distinguish enabled, disabled, misconfigured and degraded protection.
- Show the current visitor's own client IP, provider findings and actual policy
  decision on a private, non-indexable diagnostics page.
- Respect trusted proxy configuration, including Cloudflare, without trusting
  arbitrary client-provided IP headers.
- Work alongside optional ConfirmEdit / Cloudflare Turnstile. Missing either
  Turnstile key disables Turnstile, without introducing another captcha fallback.
- Keep production credentials and deployment-specific settings outside this
  public repository.

## Development plan

Start with the [release tracking issue](https://github.com/Tornevall/mediawiki-dnsbl/issues/2).
The [roadmap](ROADMAP.md) links individual tasks, dependencies and release gates.
The [architecture notes](docs/architecture.md) define the intended separation of
DNS answers, provider findings and registration decisions.

All project documentation, issue reports and developer instructions are written
in English. See [AGENTS.md](AGENTS.md) for implementation rules.

## Reference implementation and license

The [WordPress DNSBL plugin](https://github.com/Tornevall/tornevall-wp-dnsbl) is a
behavioral reference. Source and dependency licensing must be reviewed before
any code is reused; WordPress-specific integration is not portable unchanged.
The existing [MIT license](LICENSE) is preserved. No WordPress code has been
copied as part of this project setup.
