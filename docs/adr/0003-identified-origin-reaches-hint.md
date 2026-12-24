# ADR 0003: Knowledge identified from binaries can reach `hint`

**Status:** Accepted (2026-12-24)
**Date:** 2026-12-24
**Deciders:** fission-data maintainers

## Context

Trust caps `consumer_policy` by `origin`. `identified` (the upstream and license
basis are known, but the source was not verified) capped at `display_only`, and
Fission applies only `hint` and above.

Function identification for libraries that ship without source, such as the
Microsoft C runtime, can only be `identified`. Under the old cap such a knowledge
base could name nothing, however well it had been tested, so it could not take
over from Function ID.

## Decision

`identified` caps at `hint`.

The rest of the rule is unchanged: `unverified` and `conflicting` stay `blocked`,
so identified knowledge needs a valid attestation before a consumer applies it,
and it never becomes `strong_hint` or `authoritative`.

The rule applies to every domain, not to function names alone. Tools that
materialize trust under this rule record `trust_policy_version` `1.1.0`.

## Consequences

- A review, test or proof attestation now lets an identified claim drive analysis
  as a hint. An identified semantic fact with a review is affected the same way.
- No committed dataset changes: all of them are `source_verified`.
- Readers built before this decision reject an image that stores `hint` for an
  identified claim, because it exceeds their ceiling. They fail closed.

## Alternatives

- **Keep the cap and let Fission apply `display_only` names.** Names drive
  analysis in the consumer, so this would have made `display_only` mean something
  else.
- **Keep the cap and add an opt-in switch in Fission for unverified names.**
  Smallest change, but the knowledge would carry no verification at all.
