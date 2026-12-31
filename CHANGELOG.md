# Changelog

## Unreleased

- Configure weekly GitHub Actions Dependabot security updates (routine version updates disabled) and private vulnerability reporting guidance without changing extension behavior or release gates. [#13](https://github.com/Tornevall/mediawiki-dnsbl/issues/13)

- Initial standalone MediaWiki DNSBL extension with explicit multi-provider registration policies, IPv4/IPv6, bounded DNS transport, cache, exemptions, localized status page and footer.
- Dynamic/policy-only, deprecated, unknown and error responses do not block; independent abuse listings can block.
- Disabled by default; deployment requires explicit configuration and verification.
