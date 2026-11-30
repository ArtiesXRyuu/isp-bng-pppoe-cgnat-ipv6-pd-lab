# Release acceptance

The candidate version is **v1.0.0-rc1**. The [test matrix](test-matrix.md) indexes
all 59 IDs. [The source matrix](../tests/matrix.yml) defines applicability and
evidence. Earlier results are preserved in [stage status](status.md).

Source readiness requires the verified manifest, static and unit plan, all
userspace reference suites, and workflow checks. Runtime acceptance requires
the same clean commit and pinned inputs, actual scanned images and owned Linux
runs. A recorded failure stays visible when suites overlap. The required
negative preflight observation is independent of positive runtime preflight.

| ID | Required release evidence | Managed host outcome |
| --- | --- | --- |
| Z01 | Clean source checks, verified build, owned service setup, health, sealed report and teardown for each profile | BLOCKED before the Linux chain |
| Z02 | Duplicate refusal, two deployments, repeated destroy and a preserved foreign sentinel for each profile | BLOCKED before deployment |
| Z03 | Every applicable ID across both profiles, excluding Z03 itself | BLOCKED by missing runtime and partial coverage |
| Z04 | Verified source manifest and docs with actual image-specific Trivy, SBOM and provenance | Source verification is separate. Complete Z04 is BLOCKED |
| Z05 | Verified quality reports, sanitized evidence and an evidence-bound CV | Qualified when the clean release decision reports Z05 PASS |

```sh
make check-release
make release-check RUN_ID="$STATIC_RUN $USERSPACE_RUN $NEGATIVE_RUN $BUILD_RUN $SMOKE_RUN $FULL_RUN $PERFORMANCE_RUN $SCALE_RUN" RELEASE_OUTPUT=artifacts/runtime-release.json
```

Collect matching sealed inputs with the [operator checklist](deployment/final-validation-checklist.md).
A valid blocked decision records the exact commit, source-manifest hash and
verified run hashes. The [limitation register](known-limitations.md) tracks
open implementation coverage and runtime dependencies.
