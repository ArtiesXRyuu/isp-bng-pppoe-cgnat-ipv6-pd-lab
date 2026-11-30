# Final Linux acceptance checklist

Perform these operations on an approved isolated runtime host. The [quickstart](quickstart.md) defines private checkout, locked dependencies, signed resolution, the `lab_make` helper and the active preflight. Stage 12 release evidence must reference one clean commit and matching configuration, lock and image identities. Use a single profile at a time.

1. Review the [limitation register](../known-limitations.md) and provision kernel, Docker, Containerlab, cgroup and systemd prerequisites. Run observational preflight, resolve signed exact inputs, review and apply verified lock changes, bootstrap explicitly and run active preflight for both profiles.
2. Prepare checksum-verified static tools and userspace references using [central validation](../operations/validation.md). Run the code checks in a fresh checkout of the candidate revision.

```sh
make check-release
make validate
make validate-userspace
```

3. Record real missing-prerequisite evidence for T04/C03 on an unprivileged environment at the same clean commit. Run IDs from a healthy Linux host prove a different condition. Keep the sealed run directories and transfer them privately to the release evaluator without modifying their contents or permissions. The expected blocked runs here exit 2.

```sh
make validate-smoke PROFILE=smoke APPLY=1
make validate-full PROFILE=full APPLY=1
```

4. On the authorized target, build and verify all target images, Trivy scans, SBOMs and provenance. Optionally verify manual service access, record the printed owned ID, and close that deployment before the harness starts.

```sh
lab_make validate-build PROFILE=full APPLY=1
lab_make up PROFILE=smoke APPLY=1
lab_make healthcheck PROFILE=smoke
lab_make down PROFILE=smoke INSTANCE="$INSTANCE" APPLY=1
lab_make up PROFILE=full MONITORING=1 APPLY=1
lab_make monitoring-status PROFILE=full
lab_make down PROFILE=full INSTANCE="$INSTANCE" APPLY=1
```

5. Run the separate owned harness suites. Full includes security, reconnect resilience and monitoring exercises. Separate security and resilience targets are available for scoped diagnosis. Use the largest intended scale tier once to sequence the six-circuit witness and the 10, 25, 50 and 100 tiers with early stops. On failure, `RETAIN_ON_FAILURE=1` preserves the owned scope when supported. Inspect private evidence and reconcile pending recovery before another deployment.

```sh
lab_make validate-smoke PROFILE=smoke APPLY=1
lab_make validate-full PROFILE=full APPLY=1
lab_make validate-performance PROFILE=full APPLY=1
lab_make validate-scale SUBSCRIBERS=100 APPLY=1
```

6. Verify individual manifests with `check-evidence` and read reports with `report`. Replace the ID variables below with the specific sealed run IDs. Supply the negative witness plus clean static, userspace, build, smoke, full, performance and scale runs. A supplied observed failure stays visible when suites overlap. Use a new output filename for each decision.

```sh
lab_make check-evidence RUN_ID="$FULL_RUN"
lab_make report RUN_ID="$FULL_RUN"
lab_make release-check RUN_ID="$STATIC_RUN $USERSPACE_RUN $NEGATIVE_RUN $BUILD_RUN $SMOKE_RUN $FULL_RUN $PERFORMANCE_RUN $SCALE_RUN" RELEASE_OUTPUT=artifacts/runtime-release.json
```

7. Share only sanitized projections and the commit-bound decision. See [evidence handling](../operations/evidence-collection.md). Check native GitHub dependency review independently with the required authenticated access. When recovery is pending use the [recovery runbook](../operations/recovery.md) and destroy only the recorded owned instance. A blocked or inconclusive mandatory result prevents stable acceptance.

Execution-only work includes dependency acquisition, target build/security checks, live protocol tests, measurements and cleanup verification. Code work may still be required for uncovered expanded-scale data paths, R04/R05 geometries, or defects discovered by the Linux tests. Follow the [acceptance matrix](../test-matrix.md) and [known limitations](../known-limitations.md).
