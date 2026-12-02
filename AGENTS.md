# Repository guidance

- Standalone MIT-licensed MediaWiki extension; support MediaWiki 1.43 and PHP 8.3+. Never patch MediaWiki core or copy GPL plugin code into this repository.
- Support independent DNSBL policies. Never block dynamic/PBL-only, deprecated, unknown or error codes. Use only explicit independently documented abuse classifications; fail open on DNS failure.
- Use MediaWiki's trusted request IP, never raw proxy headers. Never put personal status results into page/parser/CDN caches, logs or metadata.
- Preserve ConfirmEdit and other authentication checks. No live account creation for verification.
- Use linked issues and PRs, run focused regression tests and PHP lint, update README and CHANGELOG; do not deploy without authorization.
