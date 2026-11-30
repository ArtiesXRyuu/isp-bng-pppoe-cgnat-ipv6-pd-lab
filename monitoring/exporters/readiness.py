"""Read back local readiness, target health, and five provisioned dashboards."""

import base64
import json
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

DASHBOARDS = (
    "subscriber-overview",
    "dual-stack-nat",
    "bgp-transit",
    "qos-traffic",
    "system-health",
)


def check(root, port=3000, prom=9090, exporter=9910):
    client = build_opener(ProxyHandler({}))

    def get(port, path, *, auth=None, parse=True):
        headers = {"Authorization": auth} if auth else {}
        query = Request(f"http://127.0.0.1:{port}{path}", headers=headers)
        try:
            with client.open(query, timeout=0.8) as response:
                payload = response.read(512 * 1024 + 1)
                if len(payload) <= 512 * 1024:
                    return json.loads(payload) if parse else response.status == 200
        except (OSError, ValueError):
            pass
        return None

    auth = (
        "Basic "
        + base64.b64encode(b"isp-operator:" + (root / "credentials/admin").read_bytes()).decode()
    )
    health = get(port, "/api/health") or {}
    provisioned = []
    datasource = {}
    if health.get("database") == "ok":
        datasource = get(port, "/api/datasources/uid/isp-prometheus/health", auth=auth) or {}
        for name in DASHBOARDS:
            row = get(port, "/api/dashboards/uid/lab-" + name, auth=auth) or {}
            if (
                row.get("dashboard", {}).get("uid") == "lab-" + name
                and row.get("meta", {}).get("provisioned") is True
            ):
                provisioned.append(name)
    result = get(prom, "/api/v1/targets") or {}
    targets = result.get("data", {}).get("activeTargets", [])
    fresh = get(prom, "/api/v1/query?" + urlencode({"query": "isp_lab:source_fresh"})) or {}
    logger = (
        get(prom, "/api/v1/query?" + urlencode({"query": "isp_lab_operational_log_ready"})) or {}
    )
    log_samples = logger.get("data", {}).get("result", [])
    return {
        "exporter": bool(get(exporter, "/metrics/bng", parse=False)),
        "prometheus": bool(get(prom, "/-/ready", parse=False)),
        "grafana": datasource.get("status") == "OK" and len(provisioned) == len(DASHBOARDS),
        "dashboard_uids": provisioned,
        "active_targets": sum(row.get("health") == "up" for row in targets),
        "fresh_sources": len(fresh.get("data", {}).get("result", [])),
        "log_storage_ready": len(log_samples) == 1 and log_samples[0]["value"][1] == "1",
    }


if __name__ == "__main__":
    print(json.dumps(check(Path("/run/isp-monitoring"))))
