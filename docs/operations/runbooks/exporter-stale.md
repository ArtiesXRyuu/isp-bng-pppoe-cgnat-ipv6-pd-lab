# Exporter stale

## Alert condition

ExporterStale

## Scope and impact

Scrapes are failing or one of the trusted sources has expired. Affected telemetry is unknown. Compare actual network health independently.

## PromQL

```promql
isp_lab_source_up == 0 or isp_lab_snapshot_deadline_timestamp_seconds <= time() or up == 0
```

## Read-only diagnosis

Check job-level scrape health and last source success. Inspect the monitoring timer and verified namespace identity before assuming a source outage.

## Source verification

`make monitoring-status PROFILE=full`, `systemctl status isp-bng-monitoring-<owned-instance>.timer`, and the NMS-local API readback documented in monitoring operations.

## Expected evidence

Each expected source has a fresh witness and each target is up. An HTTP success alone does not prove source health.

## Safe recovery and explicit mutation requirements

Use `make stop-monitoring PROFILE=full APPLY=1` and `make configure-monitoring PROFILE=full APPLY=1` only for the affected owned monitoring stack.

## Rollback

Keep monitoring stopped if it remains unstable. Traffic and authoritative records remain available.

## Escalation

Escalate reboot, namespace replacement, clock discontinuity, rootless runtime limitations, or missing dependency provenance.

## Source and process isolation

A healthy job can contain a missing source. Compare the inventory-derived
`isp_lab:source_expected` vector with `isp_lab:source_fresh` by both `node`
and `source`. Read monitoring status for configuration, process, socket,
and Grafana provisioning checks. Complete subscriber and routing diagnosis
through their independent service witnesses.
