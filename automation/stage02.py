"""Shared Stage 02 paths, image roles and version-lock access."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "isp-bng-lab"
VARIANT = "stage02"
MANAGEMENT_DEVICE = "eth0"
IMAGE_ROLES = {
    "bng": "bng",
    "cpe": "cpe",
    "access-switch": "switch",
    "aggregation": "switch",
    "cgnat": "cgnat",
    "edge": "router",
    "upstream": "router",
    "host": "endpoint",
    "internet": "endpoint",
    "aaa": "aaa",
    "database": "database",
    "monitoring": "lifecycle",
}


def load_lock():
    return tomllib.loads((ROOT / "versions.lock").read_text(encoding="utf-8"))


def image_name(family):
    return f"{PROJECT}/{family}:{VARIANT}"


def image_family(plan, role):
    return role if role == "monitoring" and plan.get("monitoring") else IMAGE_ROLES[role]
