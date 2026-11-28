# Verify subscriber QoS

`make qos-config` derives the service-plan artifact from inventory and
cross-checks the RADIUS renderer. Provisioned SQL plans remain authoritative
for the running subscriber. Rates are decimal kbit/s.

| Plan | Download Mbps | Upload Mbps | Filter-Id |
| --- | ---: | ---: | --- |
| Basic | 25 | 5 | `25000/5000` |
| Standard | 100 | 20 | `100000/20000` |
| Premium | 250 | 50 | `250000/50000` |

`make qos-status PROFILE=smoke` compares SQL and the NAS rate reported
for the exact Class, NAS session ID, PPP ifindex and device group.
It inspects the TBF rate, burst and queue bound, the ingress hierarchy,
and a single all-protocol u32 action with a zero mask and drop-on-excess
policing. tc byte rates convert from decimal kbit/s by multiplying by 125.
Counters are reported separately for shaping and policing. Older iproute2
releases can omit police rate and burst from JSON. For those fields the
verifier compares the same action index in tc's quantity display and
reports the data source.

Pinned Accel-PPP's `parse_string_simple` reads download before upload,
and `install_police` creates one `ETH_P_ALL` terminal u32 selector with
a zero key/mask. Both families share the one policer and one TBF. This
source and parser review does not establish the operating rate in a live
kernel. Missing, conflicting or stale state is reported as pending.

Stage 08 checks that both directions are shaped before renewals in either
protocol family. Missing or changing QoS evidence leaves the subscriber
pending. A plan mutation first fences both affected subscriber grants.
The tc read verifies the root hierarchy and all ingress actions, then
binds the shared action to its kernel index and reads the exact bytes per
second and conform/exceed decisions through rtnetlink in the owned BNG.
Older iproute2 text supplies displayed burst information and remains
subject to the exact kernel rate comparison. Changes to the action
identity invalidate a performance counter delta.
