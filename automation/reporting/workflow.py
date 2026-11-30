"""Validate the narrowly scoped privileged runner exception."""

from pathlib import Path

import yaml

from automation.runtime import LabError
from automation.stage02 import ROOT

TRUSTED_IF = (
    "github.event_name == 'workflow_dispatch' && github.event.repository.private && "
    "github.repository == 'ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab' && "
    "github.ref == 'refs/heads/main' && vars.ENABLE_TRUSTED_ISP_RUNNER == 'true' && "
    "inputs.approve"
)
LABELS = ["self-hosted", "linux", "x64", "isp-lab-isolated"]


def check_trusted(path, events, job_id, job):
    if (
        Path(path).name != "integration.yml"
        or job_id != "owned-kernel"
        or set(events) != {"workflow_dispatch"}
        or job.get("runs-on") != LABELS
        or job.get("if") != TRUSTED_IF
        or job.get("environment") != "isp-lab-approved"
        or job.get("timeout-minutes") != 90
        or job.get("permissions", {"contents": "read"}) != {"contents": "read"}
    ):
        raise LabError("unexpected runner or job permissions")
    for step in job["steps"]:
        if step.get("uses", "").startswith("actions/checkout@"):
            if step.get("with") != {"ref": "${{ github.sha }}", "persist-credentials": False}:
                raise LabError("privileged checkout must pin the dispatched main commit")
        if any(
            token in step.get("run", "")
            for token in (
                "github.event.pull_request",
                "inputs.ref",
                "curl |",
                "docker system prune",
            )
        ):
            raise LabError("unsafe trusted runner command")


def main():
    from automation.security_gate import check_actions

    workflows = ROOT / ".github/workflows"
    check_actions(sorted(workflows.glob("*.yml")))
    data = yaml.safe_load((workflows / "integration.yml").read_text())
    config = data.get("on", data.get(True))
    if not config["workflow_dispatch"]["inputs"]["approve"]["required"]:
        raise LabError("trusted runtime requires manual approval input")
    print("Workflow trigger and trusted runner policy verified statically.")


if __name__ == "__main__":
    main()
