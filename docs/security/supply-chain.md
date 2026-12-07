# Supply-chain security and release evidence

The existing dependency resolver authenticates the dated Ubuntu Snapshot
metadata with the archive keyring. The image build requires the existing
package and source checksums, exact package plans, and base manifest digest.
Buildx metadata binds provenance to the loaded image configuration digest.
The same rootful local Docker endpoint is used for actual image inspection
and scanning.

`make security-scan` builds and scans every unique result. The pinned Trivy
scanner produces a package and vulnerability report. Its output records
database version and timestamps, image ID, package, installed and fixed
versions, CVE and severity. The CycloneDX conversion uses the same package
report and must carry the same image identity. The release gate verifies
file hashes and current image IDs before generating a release manifest.
Critical findings block release. The release gate rejects nonempty exception
lists until an independently verifiable human approval mechanism is available.
Approval text, a review URL and an approver name do not authorize an exception.
The repository currently has no exceptions.

The gate binds the pinned scanner and database times to a report less than
24 hours old. The report must include the Ubuntu package inventory and
unfiltered results. Vulnerability package/version/PURL tuples must match the
reported packages, and the CycloneDX inventory must match exactly. Buildx
provenance must bind image config and manifest descriptors to the Dockerfile
invocation, platform, ordered build times and pinned Ubuntu manifest material.
The local evidence manifest is mutable by its owner. It is not a signed
attestation. Missing evidence, stale dependency inputs or inconsistent
package plans keep the release gate closed.

The workflows use commit-pinned Actions, `contents: read`, checkout with
credential persistence disabled, and hosted runners. GitHub-native dependency
review at the time of the private repository validation could not be verified because its API
returned HTTP 403. The native job remains available through the
`ENABLE_NATIVE_DEPENDENCY_REVIEW` repository variable after feature access
is verified. The default workflow records native review as blocked and runs
a separate static exact-pin/hash review and `pip check`. The fallback does
not obtain GitHub vulnerability or license findings. An enabled native job
fails visibly on dependency-policy or access errors.
`pull_request_target`, privileged self-hosted runners and repository secrets
are outside the security workflow contract.

The image, Trivy and SBOM results are blocked when signed package inputs or
the rootful runtime are unavailable. Local parser checks and a tool version
check count as tool verification only.

## Stage 10 monitoring image

The optional monitoring family uses pinned Prometheus release archive SHA-256
and official Grafana Ubuntu AMD64 manifest digest from `versions.lock`.
Prometheus and promtool are both checked against the release version at build.
Grafana's verified source artifact, target exact Python/util-linux Ubuntu package
plan, runtime source fingerprints, Buildx provenance, Trivy and CycloneDX SBOM
are covered by the existing release gate. The target image still requires the
signed Ubuntu Snapshot and existing package-resolution gates. Native GitHub dependency-review status was blocked in the recorded environment; current feature access requires separate verification.

Stage 11 combines the existing pinned workflow checks with sanitized
artifact export and a separately authorized trusted runner. Release
evaluation requires clean, fresh, configuration-matched evidence and
actual native GitHub dependency review. The static lock and hash fallback
remains a separate source-level check.
