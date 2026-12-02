# First release roadmap

Tracking issue: [#2](https://github.com/Tornevall/mediawiki-dnsbl/issues/2).

The initial implementation is proposed in [PR #12](https://github.com/Tornevall/mediawiki-dnsbl/pull/12), linked to #1. The tasks below remain open until their individual acceptance criteria are verified. P0 denotes a correctness or foundation blocker;
P1 denotes a required integration or delivery feature for this first release.

| Priority | Task | Dependencies |
| --- | --- | --- |
| P0 | [#3 Review WordPress behavior, provider flags and reuse licensing](https://github.com/Tornevall/mediawiki-dnsbl/issues/3) | None |
| P0 | [#4 Standalone MediaWiki extension foundation](https://github.com/Tornevall/mediawiki-dnsbl/issues/4) | None |
| P0 | [#5 Multiple providers and bounded IPv4/IPv6 lookups](https://github.com/Tornevall/mediawiki-dnsbl/issues/5) | #3, #4 |
| P0 | [#6 Never block dynamic-only or PBL-only listings](https://github.com/Tornevall/mediawiki-dnsbl/issues/6) | #3, #5 |
| P0 | [#7 Consistent web and API registration enforcement](https://github.com/Tornevall/mediawiki-dnsbl/issues/7) | #4, #5, #6 |
| P1 | [#8 Visible status and private own-IP diagnostics](https://github.com/Tornevall/mediawiki-dnsbl/issues/8) | #4, #5, #6 |
| P1 | [#9 Optional ConfirmEdit / Turnstile interoperability](https://github.com/Tornevall/mediawiki-dnsbl/issues/9) | #4, #7 |
| P0 | [#10 CI and regression coverage](https://github.com/Tornevall/mediawiki-dnsbl/issues/10) | #4–#9 |
| P1 | [#11 Configuration documentation and reversible rollout](https://github.com/Tornevall/mediawiki-dnsbl/issues/11) | #10 |

## Sequence

1. Establish the standalone extension foundation and review the reference source.
2. Implement resolver/provider boundaries and prove dynamic-only non-blocking
   behavior before connecting registration enforcement.
3. Implement web/API integration, diagnostics and optional captcha coexistence.
4. Complete regression coverage and installation documentation, then prepare a
   versioned, opt-in deployment with a rollback path.

Tests should be written alongside each implementation step; the dedicated CI
task consolidates release evidence rather than postponing tests until the end.

## Release gates

- Dynamic-only/PBL-only addresses are never rejected on that basis alone.
- Mixed flags and provider-specific codes are interpreted correctly.
- DNS failures and unknown replies never masquerade as abuse findings.
- Both web and API registration obey the same explicit policy.
- Trusted client-IP resolution works for IPv4/IPv6 and supported proxies.
- Personalized own-IP responses cannot leak through shared caches.
- Missing Turnstile keys disable Turnstile without another captcha fallback.
- Public source and release artifacts contain no production credentials.
- A generic MediaWiki installation works independently of the deployment site.

The first implementation and deterministic checks do not establish that the integration and deployment gates have passed.
