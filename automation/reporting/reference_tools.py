"""Prepare exact upstream reference tools for hosted validation."""

import argparse
import tarfile
from pathlib import Path

from automation.images import download
from automation.runtime import run
from automation.stage02 import load_lock


def extract(archive, member, target):
    with tarfile.open(archive) as bundle, bundle.extractfile(member) as source:
        target.write_bytes(source.read())
    target.chmod(0o755)


def prepare(directory, with_grafana=False):
    lock = load_lock()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    prom = lock["runtime"]["monitoring"]
    version = prom["prometheus_version"]
    folder = f"prometheus-{version}.linux-amd64"
    work = directory / folder
    work.mkdir(exist_ok=True)
    archive = directory / "prometheus.tar.gz"
    download(prom["prometheus_archive"], archive, prom["prometheus_sha256"])
    for name in ("prometheus", "promtool"):
        extract(archive, f"{folder}/{name}", work / name)
    gitleaks = lock["development"]["gitleaks"]
    name = gitleaks["artifact"]
    archive = directory / name
    download(
        f"https://github.com/gitleaks/gitleaks/releases/download/v{gitleaks['version']}/{name}",
        archive,
        gitleaks["sha256"],
    )
    extract(archive, "gitleaks", directory / "gitleaks")
    accel = lock["stage02"]["accel_ppp"]
    download(accel["archive"], directory / "accel-ppp.tar.gz", accel["sha256"])
    if with_grafana:
        image = prom["grafana_image"]
        run("docker", "pull", "--platform", "linux/amd64", image, timeout=200, capture=False)
        container = run(
            "docker", "create", "--platform", "linux/amd64", image, timeout=20
        ).stdout.strip()
        try:
            run(
                "docker",
                "cp",
                f"{container}:/usr/share/grafana",
                directory / "grafana",
                timeout=120,
            )
        finally:
            run("docker", "rm", container, timeout=30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--grafana", action="store_true")
    args = parser.parse_args()
    prepare(args.output, args.grafana)
