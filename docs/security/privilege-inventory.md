# Container privileges and inspection

Each image declares UID/GID 65534:65534 and the idle entrypoint runs without
effective capabilities. The owned lifecycle uses controlled UID 0 Docker exec.
Actual capabilities depend on Containerlab and Docker; security status checks
the entrypoint and controlled exec UID/GID, effective, permitted and bounding
sets, seccomp and NoNewPrivs. It records the Docker AppArmor profile and
container resource settings.

| Nodes or services | Additional requested capabilities | Special device and state |
| --- | --- | --- |
| HOST-01 through HOST-06 | NET_ADMIN for owned endpoint configuration | No device mapping. Resolver state is private to the container. |
| CPE-01 through CPE-06 and PPP/PD processes | NET_ADMIN for PPP, routes and qdiscs | /dev/ppp. Runtime state in /run and private PPP credentials in /etc/ppp. |
| Access switches and aggregation | NET_ADMIN for bridges, VLANs and tc | No device or persistent mount. |
| BNG-01 and BNG-02 and Accel-PPP | NET_ADMIN for PPP and forwarding | /dev/ppp. Private Accel config, CLI and supervision in /run. |
| CGN-01 and NAT collector | NET_ADMIN for nftables, conntrack and forwarding | One owned writable NAT evidence mount when enabled. |
| EDGE-01 and UPSTREAM-01 and FRR | NET_ADMIN. SYS_ADMIN on the existing Stage 08 FRR topology for its kernel setup. | FIB, VTY and private config owned by the lab. |
| INTERNET-01 simulator | NET_ADMIN for owned interfaces and policy | No device or persistent mount. |
| AAA-01 and FreeRADIUS | NET_ADMIN for namespace policy. FreeRADIUS runs as its service account. | Private runtime files under /run. |
| DB-01 and PostgreSQL | NET_ADMIN for namespace policy. PostgreSQL runs as its service account. | One owned writable PostgreSQL state mount. |

Docker's default capability set includes NET_RAW, used by PPP/discovery or
existing diagnostics, and NET_BIND_SERVICE, which supports the existing
low-port DNS service where needed. Stage 09 bounds observed capability sets
against the reviewed Docker defaults plus the explicit role additions.
It rejects host networking or PID/IPC, explicit unconfined settings,
privileged mode, Docker-socket mounts, and published ports. The default
rootfs is writable. System-wide no-new-privileges, stricter per-service
capability dropping, mandatory AppArmor policy, and per-node resource caps
need target runtime verification. The repo does not claim these settings
are enabled universally. The shared host kernel and controlled Docker access
remain high-trust boundaries.

## Stage 10 monitoring privileges

| Component | Runtime authority |
| --- | --- |
| Trusted host collector | Existing deployment inspection, fixed read-only Docker exec and namespace reads, aggregate SQL query, sanitized host evidence I/O |
| DB aggregate query | Local PostgreSQL peer startup and `SET LOCAL ROLE isp_metrics` inside a read-only transaction |
| Exporter, Prometheus, Grafana | UID/GID 65534, empty capability sets, no supplemental groups, no-new-privileges, NMS-local loopback |
| NMS runtime storage | Owned 512 MiB tmpfs with nosuid, nodev and noexec; no bind mounts or published services |
