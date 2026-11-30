import json
import re
from pathlib import Path

import jsonschema
import yaml

from automation.observability import FILES, grafana_ini
from monitoring.exporters.readiness import DASHBOARDS


def test_provisioning_dashboard_schema_no_data_and_queries():
    dirs = FILES / "grafana"
    schema = json.loads(Path("schemas/monitoring-dashboard.schema.json").read_text())
    metrics = set(yaml.safe_load((FILES / "metrics-contract.yml").read_text())["metrics"])
    records = yaml.safe_load((FILES / "prometheus/recording-rules.yml").read_text())
    metrics |= {row["record"] for group in records["groups"] for row in group["rules"]}
    source = yaml.safe_load((dirs / "provisioning/datasources/prometheus.yml").read_text())
    uid = source["datasources"][0]["uid"]
    assert source["datasources"][0]["url"] == "http://127.0.0.1:9090"
    names = {path.stem for path in (dirs / "dashboards").glob("*.json")}
    assert names == set(DASHBOARDS)
    for name in names:
        doc = json.loads((dirs / "dashboards" / (name + ".json")).read_text())
        jsonschema.Draft202012Validator(schema).validate(doc)
        assert doc["uid"] == "lab-" + name
        for panel in doc["panels"]:
            query = panel["targets"][0]["expr"]
            assert panel["datasource"]["uid"] == panel["targets"][0]["datasource"]["uid"] == uid
            assert set(re.findall(r"isp_lab[_:][a-z_0-9]+", query)) <= metrics
            assert "vector(0)" not in query and "or on" not in query
    interface = records["groups"][0]["rules"][2]
    assert "8 * rate(isp_lab_interface_bytes_total[2m])" in interface["expr"]


def test_grafana_has_private_credential_files_and_loopback_listener():
    config = grafana_ini("/run/isp-monitoring")
    assert "http_addr = 127.0.0.1" in config
    assert "admin_password = $__file{/run/isp-monitoring/credentials/admin}" in config
    assert "preinstall_disabled = true" in config
    assert "allow_sign_up = false" in config
