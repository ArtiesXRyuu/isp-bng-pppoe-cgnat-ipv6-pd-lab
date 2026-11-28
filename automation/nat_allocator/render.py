"""Write canonical, versioned JSON and CSV mapping artifacts."""

import csv
import io
import json

from automation.nat_allocator.allocator import VERSION


def render(mapping):
    digest = mapping.digest
    artifact = {**mapping.payload(), "mapping_sha256": digest}
    output = io.StringIO()
    fields = [*artifact["entries"][0], "mapping_version", "mapping_sha256"]
    writer = csv.DictWriter(output, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(
        {**row, "mapping_version": VERSION, "mapping_sha256": digest} for row in artifact["entries"]
    )
    artifact["entries"] = [
        {**row, "mapping_version": VERSION, "mapping_sha256": digest} for row in artifact["entries"]
    ]
    return json.dumps(artifact, indent=2) + "\n", output.getvalue()
