# Bootstrap and images

`make bootstrap` prints the installation plan and can run before creation
of a Python venv. `make bootstrap APPLY=1` is an explicit root action on the
isolated target VM. It downloads a checksum-verified Containerlab archive,
installs the host prerequisite set from the approved Ubuntu snapshot, and
installs Containerlab to `/usr/local/bin` when absent. The existing shell
PATH is used to detect a compatible installation. Bootstrap leaves system
apt source lists, existing images, and other labs alone. Standard package
installation may start the local Docker service. Create the locked venv in
the checkout using the README instructions.

## Verify and apply dependency pins

On the isolated Ubuntu 24.04 amd64 VM, start in a trusted checkout with
Python 3, APT, and the Ubuntu archive keyring installed by the OS. Run the
resolver first as an unprivileged user.

```sh
make resolve-dependencies
make resolve-dependencies APPLY=1
```

The default command verifies the dated Ubuntu Snapshot and writes
`generated/dependency-verification.json` and, after complete verification,
`generated/versions.candidate.lock`. Review the report before running the
second command. The apply command repeats verification and atomically
replaces `versions.lock` only after all required scopes pass. Failed or
partial attempts preserve the lock and produce a report without a candidate.
Use `SNAPSHOT=YYYYMMDDTHHMMSSZ` on both commands to select a newer official
snapshot instead of the timestamp in the lock.

The resolver trusts the OS-provided Ubuntu archive keyring. It authenticates
the noble, noble-updates, and noble-security InRelease signatures, then
records their SHA-256 values and checks the actual amd64 package-index
bytes against the signed hashes and lengths. APT simulates host and image
dependency closure using private indexes and an empty package database.
The report lists exact candidates, architectures, and dependencies.
Simulation verifies package resolution only. Host compatibility, Docker
builds, and image security have their own checks. Installs use pinned
direct package versions and the same authenticated snapshot. The live
Ubuntu archive is useful for signature diagnostics, but publishes evolving
indexes and cannot verify the selected dated snapshot.

After applying the verified pins, run `make bootstrap APPLY=1` as root on
the isolated VM. Create the Python venv as documented in the README, then
run `make preflight PROFILE=smoke PROBE=1` as root there. Build with
`make build SCAN=1`, deploy with `make deploy PROFILE=smoke APPLY=1`,
check with `make healthcheck PROFILE=smoke`, and remove the lab with
`make destroy PROFILE=smoke APPLY=1`. Use the
[lifecycle guide](lifecycle.md) for the opt-in redeployment test.

## Image families

| Image | Contents and purpose |
| --- | --- |
| bng | Accel-PPP PPPoE binary/module from checked source, iproute2, diagnostics. Build tools remain in builder stages. |
| cpe | pppd with same-package PPPoE plugin selected by pppd version, odhcp6c, radvd, dnsmasq, nftables and networking tools. |
| switch | Linux Bridge and VLAN tooling through iproute2, and tcpdump. Stage 03 adds bridging and QinQ policy. |
| cgnat | nftables, conntrack, iproute2 and diagnostics. |
| router | Ubuntu snapshot FRRouting, iproute2 and diagnostics. BGP binaries are checked and daemons stay idle. |
| endpoint | ping, iperf3, tcpdump and iproute2 for HOST and INTERNET roles. |
| lifecycle | Common diagnostics only, used for AAA, DB and NMS process and interface tests. |

`make build` uses Docker BuildKit to build the seven targets and records
local image IDs, registry digest fields, source pins, platform, user and build
input fingerprint in ignored `generated/stage02-images.json`. The Ubuntu
image reference uses the amd64 manifest digest rather than the multi-platform
index. Apt uses the host CA bundle as a build secret without persisting it
in image layers. Build-time plugin checks are static and exercise no PPP
session. `make build SCAN=1` downloads and verifies a pinned official Trivy
release and saves dated scanner metadata, CycloneDX SBOMs, and
critical vulnerability findings under `generated/security/`. Critical findings
or scanner errors fail a scanned build. Unscanned images have status
`NOT RUN`.
