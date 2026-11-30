# Operating Stage 10 monitoring

Use the normal full dual-stack BGP profile and enable monitoring explicitly.

```sh
make monitoring-config PROFILE=full
make check-monitoring check-metrics check-dashboards check-logging
make check-alerts PROMTOOL=/absolute/path/to/verified/promtool
make build MONITORING=1
make deploy PROFILE=full BGP=1 MONITORING=1 APPLY=1
```

Follow the existing lifecycle for AAA, CGNAT, IPv6, BGP, and the normal PPPoE
fixture. Start after those runtime contracts are configured.

```sh
make configure-monitoring PROFILE=full APPLY=1
make monitoring-status PROFILE=full
make integration-monitoring PROFILE=full APPLY=1
make stop-monitoring PROFILE=full APPLY=1
```

Use the existing privileged deployment context for apply operations. The status
command is read-only. Its exit code is nonzero when any required source or target
has failed or expired. Input data collection runs from the host on a separate
timer, beginning ten seconds after the preceding cycle finishes. Common sources
have a 45-second freshness envelope. Physical interfaces and cgroups use 60 seconds.
Time-limited grant measurements also expire at their witnessed kernel or journal
deadline. Prometheus scrapes most jobs every 15 seconds and resources and
interfaces every 30 seconds. The scrape timeout is four seconds.

The default integration target reads an already configured lab. The separate
`make integration-monitoring PROFILE=full APPLY=1 EXERCISE=1` run requires
an empty full-profile state directory. It creates its own deployment, checks
live CLI/SQL agreement, disconnects and reconnects one circuit, injects a BNG
worker loss, verifies alert firing and recovery, and destroys only that instance.

## Operator access

After obtaining the container ID from the owned deployment, the trusted operator
can execute fixed readbacks inside NMS-01. The commands below require the same
Docker authority as the lifecycle. Set `NMS_ID` to the ID verified by
`make healthcheck PROFILE=full` and the owned instance labels.

```sh
docker exec "$NMS_ID" python3 -m monitoring.exporters.readiness
docker exec "$NMS_ID" python3 -c 'from urllib.request import urlopen; print(urlopen("http://127.0.0.1:9090/-/ready", timeout=2).read().decode())'
```

Grafana uses a generated admin credential held in a private file inside the
instance's tmpfs. The API readiness command handles it internally. Exporters,
Prometheus, and Grafana have no host port publications or management listeners.
Interactive browser access is blocked through the managed cloud browser unless it
can enter the owned NMS network namespace through an authorized operator route.
Keep browser access local to that namespace.

## Alerts and retention

The eight rules cover BNG worker availability, an authentication reject spike,
CGN conntrack and IPv6 prefix capacity, BGP neighbor loss, stale exporters,
unhealthy subscriber grants, and pending recovery. Capacity warnings start above
80%. The reject rule requires at least five events and a ratio above 40% over
five minutes, sustained for one minute. These are starting thresholds for this
lab. Prometheus evaluates rule state locally. External notification delivery
is outside Stage 10.

Prometheus uses seven-day or 128 MB TSDB limits plus the 512 MiB filesystem
ceiling shared with Grafana. Stop retains this runtime data while the owned
container exists. Destroy releases the tmpfs and retains private host logs and
authoritative database, NAT, PD, and ownership evidence. See [runbooks](runbooks/index.md).
