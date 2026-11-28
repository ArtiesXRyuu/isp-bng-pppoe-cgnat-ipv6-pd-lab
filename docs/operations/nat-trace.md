# Trace a simulated NAT flow

Use the tuple and UTC observation timestamp from the simulator response and
the ID of the owned deployment.

```sh
make nat-trace PROFILE=smoke ARGS='--instance INSTANCE_ID --external 198.51.100.10 --port 1300 --protocol tcp --at 2026-11-28T03:00:00Z'
```

A deterministic match identifies a candidate inside IPv4. The full timestamp
uncertainty interval must be within one evidenced NAT flow and one confirmed
grant lifetime, using inclusive starts and exclusive ends. The collector
must have reconciled coverage for the observed lifetime and no conflicting
flows or intersecting gap. NEW receipt supplies an upper bound on start.
Kernel timestamps have one-second precision. A missing kernel DESTROY
timestamp leaves no trustworthy lower bound on termination, so the result
is incomplete. A second possible flow using the same external tuple across
destination ports also makes the result incomplete, even when the two flows
could belong to the same subscriber. The tool queries `lookup_ipv4_allocation` in a read-only
transaction as `isp_report`. It checks the UTC timestamp and both sides
of a two-second tolerance interval. The interval predicates also check for
competing allocations inside that window. Stage 05 Start-inclusive and
Stop-exclusive boundaries apply. An open, missing, or out-of-order accounting
interval prevents definitive attribution.

`unique-verified-match` includes a subscriber and Class. `no-mapping`
means the tuple is outside the selected mapping. `incomplete-evidence`
covers a missing or uncertain flow or timestamp. SQL outcomes include
`no-match`, `incomplete-interval`, `ambiguous-match` and
`conflicting-allocation`. `mapping-version-mismatch` covers a requested
version or artifact incompatible with the active instance evidence.
Add `--generation GENERATION_ID` to select a retained deployment generation
of the registered instance. Each deployment generation has its own mapping,
journal and collector stream. The reporting query still needs the
corresponding live database. Files remain after default destroy. Older
unsealed logs lack the manifest and generation evidence required by the
current trace contract.
