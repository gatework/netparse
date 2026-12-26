# netparse

Pure Go parsers shared by the Gatework tools. Domain models, connection handling,
storage and change policy stay in the consuming applications.

* comware.DecodeWLAN reads service templates, their domain declarations and radio
  bindings in source order. It drops credential directives. A consumer must check
  completeness before drawing conclusions. Profile and radio source lines let
  consumers apply their own policy without re-parsing nested configuration.
  A binding may include one VLAN in the range 1–4094. Duplicate AP, group,
  group membership or model-specific radio identities make the input incomplete.
* nxos.DecodePortChannels accepts an iterator of numbered lines and returns a
  finished summary. It replaces the incremental PortChannels.Read API so a
  pending final row cannot be mistaken for complete evidence. Use IssueLines
  for diagnostics and check Complete before trusting the result. Ethernet
  abbreviations and full names identify the same physical member, even across
  wrapped rows or groups. Duplicate member claims lower coverage.
* observation.NewProjection builds a gatework.observation.v2 projection for a
  single device. Steps are one-based output positions in its original capture.
  A consumer must call Projection.Validate with receipt-backed steps in capture
  order before using any facts. Equal timestamps do not establish provenance.
  Producers emit nonzero unicast MACs as six lowercase hex pairs separated
  by colons. Validation rejects other representations, invalid addresses, out-of-range scopes,
  duplicate AP and peer identities, and facts from a different producer kind.
  Rebuild older projections from captures. Consumers own origin names, query
  filters and cross-device aggregation.

Run `make check` and `make fuzz`. All examples and tests use synthetic input.
