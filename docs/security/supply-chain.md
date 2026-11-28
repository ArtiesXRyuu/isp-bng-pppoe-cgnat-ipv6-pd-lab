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
Any unexcepted critical issue blocks release. Missing inputs, stale scanner
metadata, missing SBOMs and stale builds also close the gate.

Exceptions in `exceptions.yml` require the exact image ID, package, installed
version, CVE, justification, compensating controls, owner, independent
approver, approval review URL and expiry. Check the linked human review before
approving a repository change. The local gate validates the checked-in
approval record and expiry. The repository currently has no exceptions.

The workflows use commit-pinned Actions, `contents: read`, checkout with
credential persistence disabled, and hosted runners. Dependency review runs
on pull requests. Gitleaks runs in the existing validation workflow.
`pull_request_target`, privileged self-hosted runners and repository secrets
are outside the security workflow contract.

The image, Trivy and SBOM results are blocked when signed package inputs or
the rootful runtime are unavailable. Local parser checks and a tool version
check count as tool verification only.
