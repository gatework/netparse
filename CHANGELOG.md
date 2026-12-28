# Changelog

## [Unreleased]

## [0.6.0] - 2026-12-28

- Parse Comware WLAN `client-security ignore-authorization` as `Template.IgnoreAuthorization`. The authorization and authentication exceptions are independent. Neither flag selects an authenticator.
- Mark duplicate, malformed or unknown client security directives as partial and retain the first issue line. Use named fields when constructing `comware.Template` in Go.

## [0.5.1] - 2026-12-27

- Pin netops v2.9.0 and adopt the v1.4.0 module isolation checks. The observation formats remain unchanged.

## [0.5.0] - 2026-12-27

- Preserve numbered and band-wide Comware WLAN radio views and their template bindings across nested radio state directives.
- Reject conflicting states, invalid model or member nesting, and misplaced service template bindings. Use named fields for Profile, Radio and Binding literals.

## [0.4.0] - 2026-12-26

- Move to netops/v2. Bound Comware WLAN and NX-OS port-channel decoding with context cancellation and explicit completeness checks.
- Validate observation projections against command receipts and require explicit completeness on decode. See [the API migration notes](README.md).

## [0.3.0] - 2026-12-26

- Set the module baseline to Go 1.27.0 and test with the latest Go 1.27 patch release.

## [0.2.0] - 2026-12-26

- Add request contexts and explicit errors to both vendor decoders. Apply shared input limits to NX-OS iterators and to observation decoding.
- Reject missing WLAN directive arguments and report unverified NX-OS states as partial. Replace raw group flags with typed state, protocol and member flags.
- Validate a complete device projection before admitting facts. Check AP, BSSID, VTEP and segment identity and reject ambiguous JSON while keeping diagnostics private.
- Add `observation.ReceiptSteps` to associate dimension receipts with capture steps in their original order. Mark superseded answers and reject unmatched command proofs. `Projection.Positions` returns the distinct one-based positions used by a validated projection.

## [0.1.0] - 2026-12-26

- Parse Comware WLAN and NX-OS port-channel data with source line numbers and explicit completeness.
- Validate gatework.observation.v2 against device identity, capture steps and receipts. Rebuild older projections from their original captures.
