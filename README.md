# netparse

Pure Go parsers shared by the Gatework tools. Domain models, connection handling,
storage and change policy stay in the consuming applications.

* `comware.DecodeWLAN(ctx, content)` reads service templates, their domain declarations and radio
  bindings in source order. It drops credential directives. A consumer must check
  completeness before drawing conclusions. Profile and radio source lines let
  consumers apply their own policy without re-parsing nested configuration.
  A binding may include one VLAN in the range 1–4094. Duplicate AP, group,
  group membership or model-specific radio identities make the input incomplete.
  An omitted portal override is legitimate. A present directive missing
  its argument makes the result partial and records the first issue line.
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
  establish provenance.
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
