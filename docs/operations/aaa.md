# Stage 05 AAA operations

The saved inventory defines the management endpoints. BNG-01 is
10.255.0.25, BNG-02 is 10.255.0.26, AAA-01 is 10.255.0.30, and DB-01 is
10.255.0.31. The Stage 05 brief used 10.255.0.26 and 10.255.0.27 for the
BNGs. Inventory assigns 10.255.0.27 to CGN-01.

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| In-profile BNGs | AAA-01 | UDP 1812 | Authentication and authorization |
| In-profile BNGs | AAA-01 | UDP 1813 | Accounting |
| AAA-01 | DB-01 | TCP 5432 | FreeRADIUS SQL |
| AAA-01 | In-profile BNGs | UDP 3799 | CoA and Disconnect |
| Owned DB-01 local socket | DB-01 | Unix socket | Migration, provisioning and reporting |

Services bind their management addresses. The managed network is internal,
ports are unpublished, and the node-local nftables chains restrict source,
destination, port, and interface. CPE and HOST traffic has explicit egress
guards for these ports. BNG and CPE PPP workers need their existing namespace
capabilities and device. FreeRADIUS runs as freerad and PostgreSQL as postgres.
The only added filesystem mount belongs to DB-01 and carries its instance
data.

The existing lifecycle owns setup and teardown. These commands apply only
after the dependency and runtime gates allow an isolated installation.

    make deploy PROFILE=smoke APPLY=1
    scripts/configure-aaa.sh --profile smoke --apply
    scripts/configure-pppoe.sh --profile smoke --apply --aaa --connect-all
    make aaa-status PROFILE=smoke
    make healthcheck PROFILE=smoke

AAA startup initializes PostgreSQL, installs role credentials, takes the
migration advisory lock, applies checksum-verified migrations as one
transaction, and seeds missing rows. A live SQL query verifies local and
remote role access. FreeRADIUS then validates its configuration, binds
the configured IP, and must answer a signed SQL-backed probe from the
NAS path before BNG admission begins. The synthetic probe is separate
from PPPoE acceptance. Managed retries use the same instance data.

Normal full policy has five active circuits. Configure the full PPP
fixture explicitly with --full-fixture. --capacity-fixture adds a
temporary SQL override for SUB-006 and clears it on teardown. The PAP
smoke variant requires --pap-test on both configure commands. The
one-address pool test uses its separate smoke option.

The SQL policy matches username, declared NAS-Identifier and NAS-IP,
actual source IP, BNG-provided Called-Station-Id, CPE MAC, account status
and profile. NAS-Port-Id is the dynamic PPP interface. The pinned PPPoE
code emits the terminal through Called-Station-Id when called-sid=ifname.
The runtime config enables Message-Authenticator on Access-Request
and requires it at FreeRADIUS.

Replies send Service-Type Framed-User, Framed-Protocol PPP, Framed-Pool
subscribers, Acct-Interim-Interval 60 and Filter-Id in integer kbit/s
downstream/upstream. PostgreSQL generates a per-admission Class. The SQL
policy emits one allowed pool and never emits a static Framed-IP-Address.
The BNG build adds a narrow strict-reply check before admission. It rejects
static addresses, malformed or duplicate fields, and unsupported attributes.
The existing per-BNG dynamic pool remains the default. Both session
readiness and accounting validate allocation against that BNG's range.
Static address reservations and later-stage routing are outside this
contract. Profile delivery and installed shaper state are separate from
throughput measurement.

During AAA loss, new admission fails closed. Existing sessions can continue
until the next accounting cycle and the pinned NAS accounting failure policy.
The configuration asks the NAS to time out accounting after 20 seconds of
failure and send interim updates every 60 seconds. Timing under real
packet loss and SQL outage requires live acceptance.

## Readiness and authorization snapshots

The BNG always sends Framed-User for PPP. Signed Authenticate-Only
traffic uses the configured NAS address and NAS identity and never
creates an admission. The reserved ISP-READINESS username receives a
signed Access-Reject with a successful SQL round-trip marker. This
probe needs no subscriber credential and has no persistent rows or
probe retention. Diagnostic CHAP requests use the ordinary credential
and circuit checks and can return profile evidence without a Class.

Authorization records a policy revision and rate. Post-auth locks the
subscriber row, revalidates that snapshot, and builds the reply from
the same committed admission. Status, credential, and assignment
changes invalidate the old revision. A matching retransmission can
reuse a recent admission before accounting begins. Conflicting reuse
and duplicate admission against an open accounting session are denied.
