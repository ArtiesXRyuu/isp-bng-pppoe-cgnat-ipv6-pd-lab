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

To resolve the apt gate, retrieve `InRelease` for noble, noble-updates and
noble-security at the selected Ubuntu Snapshot timestamp. Verify signatures
with the official Ubuntu archive keyring and record the three SHA-256
values. Confirm apt package resolution for each image family and the host
packages on the target VM before marking those entries verified. Apt installs
against that snapshot only, checks Ubuntu signatures and compares the
metadata digests before installing packages. The exact frozen metadata is
used even when its freshness window expires. Select a current verified
snapshot for security refreshes.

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
session. An authorized host with official Trivy installed can use
`make build SCAN=1` to save dated scanner metadata, CycloneDX SBOMs, and
critical vulnerability findings under `generated/security/`. Critical findings
or scanner errors fail a scanned build. Unscanned images have status
`NOT RUN`.
