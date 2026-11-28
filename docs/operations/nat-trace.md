# Trace a simulated NAT flow

Use the tuple and UTC observation timestamp from the simulator response and
the ID of the owned deployment.

```sh
make nat-trace PROFILE=smoke ARGS='--instance INSTANCE_ID --external 198.51.100.10 --port 1300 --protocol tcp --at 2026-11-28T03:00:00Z'
```

A deterministic match identifies a candidate inside IPv4. Attribution also
requires a single flow evidenced by NEW and DESTROY, a reconciled collector
checkpoint spanning the lifetime and clock uncertainty, and the same grant
generation's Class. The tool queries `lookup_ipv4_allocation` in a read-only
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
After default destroy the retained files can be inspected. This command
requires the registered instance and its live reporting database.
