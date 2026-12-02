# Proposed architecture

This document records the design and release gates. The initial implementation in PR #12 introduces `Resolver`, `Policy`, `Service`, `RegistrationProvider`, `SpecialStatus`, and `Hooks`. Configuration is documented in the README. Integration and deployment validation remain separate.

## Request flow

```text
MediaWiki resolved client IP
        |
        v
Configuration and local exceptions
        |
        v
Bounded DNS resolver <--> short-lived provider/IP/config-aware lookup cache
        |
        v
Provider-specific response classification
        |
        v
Registration policy --> AuthManager result for web and API clients
        |
        +-------------> private current-visitor diagnostics
```

The provider layer turns DNS transport responses into understood findings. The
policy layer decides whether those findings justify denying registration. The
status UI consumes the same services; it must not implement a separate policy.

## Keep three kinds of results separate

| Layer | Examples | Must not imply |
| --- | --- | --- |
| DNS transport | Answers, NXDOMAIN, timeout, SERVFAIL, malformed result | That an IP is abusive |
| Provider finding | Unlisted, dynamic-only, explicit abuse, unknown code, access error | That registration is necessarily denied |
| Policy decision | Allow, deny with a specific abuse reason, exception, unavailable/degraded | That every positive answer is a block |

Raw codes must be interpreted using authoritative provider documentation.
Provider-specific error or quota replies must never be treated as abuse codes.
Providers and their return-code mappings must be explicitly configured and
validated; no unverified zone or guessed bit mask belongs in a default setup.

## Dynamic address policy

| Finding | Intended consequence |
| --- | --- |
| Not listed | Allow |
| Dynamic/dial-up/PBL only | Allow |
| Explicit, documented abuse enabled in policy | May deny |
| Both dynamic and independently understood abuse | Decide from the enabled abuse finding; dynamic is not the reason |
| Unknown code or provider cannot distinguish dynamic from abuse | No automatic denial from that finding |
| Transport/access failure | Degraded result, not an abuse finding |

The registration task specifies a non-blocking default for operational DNS
failures, with any override made explicit. Local exception rules and bypass
permissions must be documented and tested. ConfirmEdit's captcha bypass does
not automatically grant DNSBL bypass.

## Runtime states

- **Disabled:** protection is explicitly off or has not been enabled.
- **Misconfigured:** protection was requested but valid provider policy is
  unavailable. It must not be presented as working protection.
- **Enabled:** valid configured policy is used for registration checks.
- **Degraded:** one or more configured checks failed operationally; surface this
  without labeling the current address abusive.

A shared footer indicator may show only non-personal configuration/coarse health
status. Current-IP findings belong exclusively on the private diagnostics page.
No arbitrary IP lookup endpoint is planned.

## Captcha boundary

DNSBL and captcha are independent controls. Use the existing ConfirmEdit
integration for Cloudflare Turnstile rather than copying its widget or token
validation into the DNSBL provider implementation. Both Turnstile keys are
required to enable Turnstile. An absent, empty or whitespace-only key disables
it, without an alternate captcha fallback. A configured challenge that fails
validation still fails; it must not silently disable the control.

No site-specific keys or account identifiers are part of this extension. Running
without Cloudflare DNS, Cloudflare proxying or Turnstile must remain supported.

## Reference review and release evidence

Review the WordPress implementation before reusing algorithms and verify its
licensing before copying source. Record exact references in issue #3. Use fake
resolvers, provider fixtures, isolated captcha test configuration and MediaWiki
integration tests. See [ROADMAP.md](../ROADMAP.md) for the release gates.

## Initial implementation verification

The WordPress reference was reviewed at commit `6f111783cfc14f638acc58ca42c38a857952c44d` (GPLv2 or later, declared in `readme.txt`). The paths reviewed were `includes/class-dnsbl-plugin.php` (defaultResolvers, defaultFlagMap, defaultSelectedFlags, reverseIp, resolveAddr, buildLookupResult) and `docs/deprecated-dnsbl-bit-1.md`. See the [WordPress repository](https://github.com/Tornevall/tornevall-wp-dnsbl), [Tornevall flag documentation](https://tools.tornevall.net/docs/dnsbl-api), and [Spamhaus DNSBL usage](https://www.spamhaus.org/faqs/dnsbl-usage/). The implementation uses independently written code, no copied GPL source, and a conservative abuse-only Tornevall mask of 76.
