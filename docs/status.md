# Stage status

Stage 01 provides the repository, architecture, inventory, IPAM validator,
canonical renderer, and static CI workflow. The runtime remains unimplemented.
The data plane in the inventory has 24 logical nodes, six subscribers, and
23 links. The 13-node smoke profile includes the two subscriber pairs,
one access switch, one aggregation switch, one BNG, CGN, edge, upstream,
internet, AAA, and the AAA database dependency.

| Check | Status | Evidence |
| --- | --- | --- |
| F01 Valid inventory and deterministic render | PASS | `make check-config` and independent-process render test |
| F02 Invalid fixtures rejected | PASS | `make unit` passed all 47 positive and negative fixtures |
| F03 Secret and generated artifact review | PASS | Local Gitleaks scan, Git ignore and diff checks |
| F04 Lint and unit execution | PASS | `make lint` and `make unit` |
| Workflow static validation | PASS | `actionlint` and local lock/permission checks |
| Hosted GitHub Actions run | NOT RUN | Workflow provided for push and pull requests |
| Docker/Containerlab deployment and protocol validation | NOT RUN | Stage 01 uses offline checks |
| Runtime release gate | BLOCKED | Required runtime pins remain unresolved in `versions.lock` |

Stage 02 requires the prerequisites in the [roadmap](roadmap.md). Future
runtime validation must verify namespace and kernel capabilities before
deploying a topology.
