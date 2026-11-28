# Stage 04 session lifecycle

Run on an authorized isolated Ubuntu VM after the dependency pins, image
build, and Stage 03 runtime gates have been verified.

```sh
make deploy PROFILE=smoke APPLY=1
scripts/configure-pppoe.sh --profile smoke --apply --local-auth
scripts/session-control.sh connect --profile smoke --subscriber SUB-001 --apply
make pppoe-status PROFILE=smoke
scripts/capture-pppoe.sh --profile smoke --subscriber SUB-001 --apply
scripts/session-control.sh disconnect --profile smoke --subscriber SUB-001 --apply
make destroy PROFILE=smoke APPLY=1
```

Configuration checks the saved deployment and verified image IDs and
operational Stage 03 state. It validates PPP device access, capabilities,
binary and plugin paths, and nftables syntax. BNG daemons start first;
accel-cmd must report the exact home listeners. Start CPEs separately for
discovery capture, or add `--connect-all` to configure and wait for IPCP on
each eligible CPE. Status reports CLI sessions, endpoint addresses, MTU,
terminal, uptime, and the sessions visible on each available BNG.

Healthcheck reports topology, access, listeners, CPE process state,
negotiation, expected sessions and security policy. The fixture starts
with clients expected disconnected. Connect records an expected session.
An unexpectedly stopped or negotiating client fails session readiness
until IPCP and the peer policy are ready. Disconnect records an expected
stop and requires the interface, routes, state and sets to be gone.
Suspended clients in the normal full profile are expected disconnected.
A stopped BNG fails listener readiness while the other BNG's sessions
remain visible.

Changing operations use the existing root-only manifest and lifecycle lock.
Container entrypoints remain non-root. Controlled UID 0 exec starts
foreground daemons under a locked supervisor with PID start-time checks,
parent and lock ownership, bounded shutdown, and exit records. The daemon
receives a parent-death signal. CPE hooks serialize updates and associate
the generation, process, PPP interface index and address pair. They update
forwarding and NAT sets atomically and tie permissions to the current
kernel interface index. A delayed ip-down leaves a successor's
live tuple intact. Cleanup removes only the old LAN source, peer and
translated address tuple in the CPE namespace, including TCP, UDP and
ICMP. A failed firewall revoke disables the PPP interface. Conntrack
errors leave state available for cleanup retry and block readiness. The daemon and kernel release PPP routes
and IPCP allocations. The owned lab teardown stops workers before deleting
containers. Failed configuration rolls back the owned deployment.

Fixture passwords are cryptographically generated per instance and written
through stdin into mode-0600 container files. Accel's backend parses
three fields (username, password, pool marker); pppd's secrets file binds
username to the AC's CHAP name. CHAP-MD5 is a lab fixture and provides no
traffic encryption. The full fixture normally omits SUB-006 on the BNG.
Separate explicit flags admit the exceptional six-session capacity test or
select the smoke PAP and exhaustion scenarios.

Capture reconnects the selected CPE to observe real daemon traffic. Its
default report includes normalized PPPoE, control codes and identifiers,
LCP/IPCP option fingerprints and safe fields, IPv4 and MSS. Capture buffers live in a private instance-specific
temporary directory and are removed before the command returns.
`--retain-raw` requires explicit selection and keeps private pcaps under
ignored artifacts. PAP captures cannot be retained. Avoid sharing raw CHAP
traffic or process logs.
