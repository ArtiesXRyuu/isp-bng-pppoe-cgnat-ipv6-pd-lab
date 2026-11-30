# Validation evidence

A completed run lives under `artifacts/<run-id>/`. Its manifest and separate
manifest digest link evidence to the checkout, configuration and dependency
fingerprints, inventory and canonical mapping digests, actual host/tool
observations, any verified image identities, execution commands and timestamps.
The manifest and summary are schema-validated. The digest provides local
integrity and is unsigned.

```sh
make collect-evidence RUN_ID=<run-id>
make report RUN_ID=<run-id>
make check-evidence RUN_ID=<run-id>
make release-check RUN_ID="<static-run> <userspace-run> <build-run> <runtime-runs>"
```

A run directory and nested private evidence use mode 0700. Indexed files use
0600 and must be owned regular files with one link. The verifier rejects
traversal, symlinks, hardlinks, unexpected sizes, duplicate results, missing
artifacts and mismatched hashes. A run interrupted before sealing has no
qualified manifest. The release decision requires clean matching revisions,
fresh run evidence and separate verified native dependency review.

Raw command diagnostics and the fixture's route, NAT/PD, privilege,
performance, monitoring and packet evidence stay private. Normalized JUnit
omits original test arguments, captured output, tracebacks and arbitrary
properties. CI exports only a projected summary and digest, then checks the
export with Gitleaks before upload. It retains the sanitized upload for seven
days. Keep authorized forensic originals under their existing authoritative
retention contracts. Delete local run artifacts only under the operator's
normal private evidence policy.

A runtime report may index only the artifacts safely present and supported by
the fixture. Missing mandatory evidence remains blocked or inconclusive even
when the corresponding setup command ran. Re-run the named suite with the
same reviewed revision to replace stale evidence.

## Candidate checksums and commit-bound decisions

`make release-manifest` generates source metadata after all intended files
are in the Git index. The source fingerprint covers every indexed regular
file except the two release metadata files. The checksum list covers those
source files and the manifest. Verify with `make check-release` and
`sha256sum --check release/checksums.txt` from the checkout. The release
gate independently reconfirms image-specific build, Trivy, SBOM and
provenance evidence.

`make release-check RUN_ID="..." RELEASE_OUTPUT=artifacts/runtime-release.json`
evaluates fresh sealed runs at one clean revision. Choose a new filename.
The decision records the exact commit, source-manifest hash, per-run seal
hashes, profile, host platform, times, verdicts and test totals. The
tracked source metadata states evidence requirements. Scan sanitized
exports before sharing. Keep raw captures, attribution and service logs in
their private scope.
