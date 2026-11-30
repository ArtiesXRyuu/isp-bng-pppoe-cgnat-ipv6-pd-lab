# CI runner boundaries

The existing **Stage 01 validation** workflow keeps its validation and
PostgreSQL/FreeRADIUS jobs and adds a userspace reference job. Hosted runners
run locked Python, static checks, deterministic renders, reference services,
promtool, report validation and safe artifact export. Reference packages
and binaries do not become target runtime images. The security workflow
retains the static hash review and optional GitHub-native review.
GitHub-native review requires actual feature and API access.

The separate **Owned ISP runtime validation** workflow is dispatch-only.
The privileged job requires the private project repository, main at the
dispatched SHA, an explicit Boolean approval, the trusted runner switch,
the dedicated isolated runner labels and the approved environment. Treat
the environment's required reviewer policy and runner isolation as operating
prerequisites. No runner, settings, visibility, or branch rules were
provisioned by Stage 11. The workflow bounds execution and the harness
performs preflight before protocols run. The hosted target-image job uses
the existing signed dependency and security gate and remains blocked
while exact plans are unavailable.

When repository permissions support branch rules, use hosted validation,
PostgreSQL, FreeRADIUS, userspace reference and security policy as review
requirements. Require verified native review when available. The runtime
and release gates remain distinct from source quality. Do not expose the
privileged runner to arbitrary fork or external PR code.
