# Security policy

Use GitHub's private vulnerability reporting when the repository enables it.
If it is unavailable, contact the maintainer privately. Include the affected
revision, impact, and a minimal reproduction with credentials, user data, and
private traffic removed.

The lab uses synthetic subscriber identifiers. Generate future test passwords
at execution time and keep them out of Git, generated artifacts, command
output, and packet captures shared outside the lab. Keep environment files,
keys, captures, database dumps, and other local artifacts outside version
control. Revoke any exposed credential before remediating repository history.

Run future topologies on a disposable, isolated host or VM. Keep lab data
interfaces isolated from host networks, suppress external route advertisement,
and verify that the management plane is excluded from data-plane forwarding.
Future images and packages retain their upstream licenses and notices. Review
image provenance and advisories before updating the release lock.
