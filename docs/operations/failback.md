# Explicit failback

Check the Stage 09 full profile and the last completed recovery with
`make resilience-status PROFILE=full`. Read-only
`make failback PROFILE=full` previews the action. The applied command is
`make failback PROFILE=full APPLY=1`.

The controller verifies the owned image and namespace policies and checks
AAA, IPv4 and IPv6 return paths and BGP state. It closes admission for the
moved circuits, removes their discovery terminals from BNG-02, stops the
affected clients and verifies closure. The BNG-02 home circuits remain in
place. It prepares and starts BNG-01 discovery before opening new ownership
in SQL. The active clients authenticate again using BNG-01's original pool.

Use the same recovery command for an interrupted failback. Retired IPv4
addresses remain subject to the 120-second quarantine even if this causes
the original 60-second recovery target to be missed. Returning from BNG-02
requires new sessions and Classes, and does not automatically preempt service.

Migration 008 upgrades deployments that already applied migration 007.
A new ownership operation links its fence, transfer, and open commands to
the same circuit set. Immediately before transfer and before admission opens,
the controller rechecks the previous NAS's observed listeners and sessions.
If the CPE reconnects during verification, recovery discards evidence from the
old session and measures the current generation before recording success.

Migration 009 preserves this return path and distinguishes a retry of the
current SQL phase from historical success. Once ownership advances, a prior
phase's operation ID cannot authorize a mutation. Admission reservation age
does not prove termination. An unresolved reservation in a moved circuit's
active epoch needs an authenticated Stop or an explicit, verified ownership
transition.
