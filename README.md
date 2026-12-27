# netparse

Pure Go parsers shared by the Gatework tools. Domain models, connection handling,
storage and change policy stay in the consuming applications.

From v0.4.0, import shared types through `github.com/gatework/netops/v2`
(v2.0.0). Update the import paths in adapters and tests together. The
`gatework.observation.v2` wire format remains in use. Decoding now requires
explicit completeness and matching command receipts.

* `comware.DecodeWLAN(ctx, content)` reads service templates, their domain declarations and radio
  bindings in source order. It drops credential directives. A consumer must check
  completeness before drawing conclusions. Profile and radio source lines let
  consumers apply their own policy without re-parsing nested configuration.
  Numbered AP and model radios remain in `Profile.Radios`. AP group views
  `radio 2.4g`, `radio 5g` and `radio 6g` are recorded in `Profile.Bands`.
  A binding on a band has `Band` set and `Radio == 0`. Nested `radio enable`
  and `radio disable` stay in the current view's line references.
  A binding may include one VLAN in the range 1–4094. Duplicate AP, group,
  group membership or model-specific radio identities make the input incomplete.
  An omitted portal override is legitimate. A present directive missing
  its argument makes the result partial and records the first issue line.
  Token separators may include runs of spaces or tabs. SSID values keep
  internal spacing. Unknown or conflicting authentication modes also lower
  coverage. A missing value on a partial template cannot prove an exemption.
* `nxos.DecodePortChannels(ctx, lines, limits)` accepts an iterator of numbered lines and returns a
  finished summary. It replaces the incremental PortChannels.Read API so a
  pending final row cannot be mistaken for complete evidence. Use IssueLines
  for diagnostics and check Complete before trusting the result. Ethernet
  abbreviations and full names identify the same physical member, even across
  wrapped rows or groups. Duplicate member claims lower coverage.
  Use `group.State.Up()`, `group.Protocol == nxos.LACP` and
  `member.Flag == nxos.Bundled` for decisions. Unsupported flags, unknown
  protocols and conflicting up/down combinations make the summary partial.
* observation.NewProjection builds a gatework.observation.v2 projection for a
  single device. Steps are one-based output positions in its original capture.
  Call `observation.Decode(ctx, body, host, kind, steps, limits)` for a wire
  document or `p.ValidateContext(ctx, host, steps)` for in-memory data.
  Supply receipt-backed steps in capture order. Equal timestamps do not
  establish provenance. Use `cache.SummarizeCommands` for the oldest usable
  command timestamp and the combined source. `observation.ReceiptSteps`
  checks these against the supplied proofs. Several dimensions may share one
  read, but repeated reads in a single dimension need separate positions.
  For time-series evidence, retain each round and its collection ID separately.
  Producers emit nonzero unicast MACs as six lowercase hex pairs separated
  by colons. Validation rejects other representations, invalid addresses, out-of-range scopes,
  duplicate AP and peer identities, and facts from a different producer kind.
  Optional AP MAC and BSSID values follow the same rule when present.
  VTEP and live NVE rows must carry valid endpoints and consistent state.
  Rebuild older projections from captures. Consumers own origin names, query
  filters and cross-device aggregation.

## Migrating from v0.1

The two vendor decoders now return a value and an error. Pass the request
context through to each call. Parse Comware content once with
`parse.New(ctx, text, limits)`. For NX-OS pass `parse.Lines(text)` or
a sequence of existing numbered lines. The decoder counts yielded lines
and bytes, including terminators. `parse.Limits{}` applies the shared defaults
of 64 MiB and 1,000,000 lines. For JSON the same line limit also bounds the
total number of array elements, including evidence and vPC members.

On cancellation or a limit error the result is empty. Check `errors.Is` for
context errors, `parse.ErrInvalidLimits` and `parse.ErrLimit`. An unsupported
or malformed CLI row produces partial evidence. An invalid projection,
duplicate key, unknown field or extra JSON document returns
`observation.ErrInvalidProjection` without any private field or raw value.
The wire schema remains `gatework.observation.v2`.

Run `make check` and `make fuzz`. All examples and tests use synthetic input.

## Evidence and migration

Both vendor results expose `Status() evidence.Status`. Use partial results
only for individually supported positive facts. A missing header, an
unfinished row or a malformed directive cannot establish absence. An echoed
Comware response must close with a single matching prompt. A standalone
export may end at `return`. The parser records the first malformed source
line. It never includes the offending text in the issue.

Read `comware.Binding.VLAN` for an explicit per-radio override. Zero means
no override was present. The independently parsed `Template.VLAN` is
unchanged and the caller owns inheritance policy. Validate AP, group,
model and radio context before combining bindings.

For a private handoff, first verify device ownership and body digests with
the store, then derive `observation.ReceiptSteps` from the verified proofs.
Use `observation.Encode(ctx, projection, host, kind, steps, limits)` to
validate the projection before encoding it. A VNI or VRF on a binding must
be supported by an L2 segment for that VLAN at the indicated observation
time. A timestamp alone cannot establish that association. Decoding rejects
a missing or null completeness field even on a partial projection.
The synthetic fixtures under `testdata` cover valid, partial, malformed,
boundary and regression cases.
