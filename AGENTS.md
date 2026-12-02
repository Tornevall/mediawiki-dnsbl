# Development rules

## Scope and language

- Write issues, documentation, developer instructions, commit messages and code
  comments in English. Runtime messages may provide translations, starting with
  English and Swedish.
- Build an independent public MediaWiki extension. Do not patch MediaWiki core
  or depend on a particular wiki's hostname, directory layout or infrastructure.
- Initial target: MediaWiki 1.43 and PHP 8.3. Document and test compatibility
  before claiming support for other versions.
- Track implementation through the linked GitHub issues. State what is planned,
  implemented, tested and deployed separately; never mark unfinished work done.

## Provider and registration policy

- Support multiple provider adapters with explicit, documented code/flag maps.
  A positive DNS response alone is not an abuse verdict.
- Never block solely for a dynamic, dial-up or PBL listing. A mixed finding may
  block only for an independently understood abuse code enabled by policy.
- Do not invent DNSBL zones, response meanings, service terms or access keys.
  Providers unable to distinguish dynamic-only ranges from abuse cannot be
  automatic blocking sources without a safe additional classification.
- Keep transport results, provider findings and policy decisions separate.
  Distinguish NXDOMAIN/negative answers from timeouts, SERVFAIL, authorization
  failures, rate limits and unexpected codes.
- Bound DNS query time and total request time. Use explicit TTLs and
  configuration-aware lookup-cache keys.
- Use MediaWiki AuthManager/pre-authentication interfaces for both web and API
  registration. Do not block normal article reading.
- Keep disabled, invalid configuration and degraded states explicit. An unknown
  result must not silently become an abuse verdict. Implement and document the
  failure defaults agreed in the issue acceptance criteria.

## Status, IP information and privacy

- Provide a visible, accessible status link with text labels for the actual
  configured state. Do not show personal IP/result data in shared page chrome.
- Use MediaWiki's resolved client IP and trusted proxy configuration. Never
  trust arbitrary incoming forwarding headers directly.
- The own-IP special page must only inspect the current visitor, not an
  arbitrary submitted IP. Show findings and the actual registration consequence.
- Mark personalized responses private/no-store and noindex. Exclude them from
  shared page, parser and CDN caches, sitemaps and social metadata. Test isolation
  between at least two clients.
- Keep bounded backend DNS-result caching separate from personalized HTML
  caching; neither implies permission to expose other visitors' data.

## Optional Turnstile integration

- Reuse supported ConfirmEdit integration; do not create a second conflicting
  validation pipeline or require Cloudflare as a DNSBL provider or proxy.
- If either the sitekey or secret is absent, empty or whitespace-only,
  Turnstile is disabled. Never introduce QuestyCaptcha/SimpleCaptcha fallback.
- With configured Turnstile, failed validation still fails. Do not confuse
  missing configuration with a missing, invalid, expired or reused token.
- Never commit, log or render production secret keys. Use official test keys
  only in isolated test configuration.

## Source reuse, tests and delivery

- Review the WordPress reference implementation and dependency licenses before
  reusing code. Preserve source attribution and the existing MIT license unless
  an explicitly documented compatible licensing decision is made.
- Test provider semantics, dynamic-only and mixed findings, IPv4/IPv6, DNS
  failures, exception policy, web/API parity, trusted proxies, optional Turnstile
  and diagnostics cache isolation. Prefer fake resolvers and deterministic
  fixtures over live DNSBL requests.
- Do not create real production users, send test emails, rotate deployment keys
  or activate protection just to verify implementation.
- Keep deployment configuration outside this public repo. Integrate with a
  consuming site through a pinned independent clone or submodule; do not copy
  extension source into the site's history.
- No production activation or release claim until the release gates pass.

## Implementation-specific safeguards

- Preserve the MIT license; no WordPress GPL source was copied. Use documented Tornevall abuse bits only; generic policies must classify dynamic-only responses separately.
- Keep provider display labels public and never expose keyed query zones or resolver credentials.
- Run `php tests/run.php` and PHP lint before proposing changes. Do not equate unit verification with the full release gates.
