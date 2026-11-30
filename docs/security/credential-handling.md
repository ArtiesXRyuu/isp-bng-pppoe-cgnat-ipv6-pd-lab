# Stage 05 credential handling

Each deployment generates distinct NAS RADIUS and Dynamic Authorization
keys, PostgreSQL role passwords, and lab subscriber passwords from the
OS random source. Provisioning uses secret-free audit records. Secrets
travel via stdin or private credential files. They are absent from
process arguments, Docker environment metadata and renderer output.
Mode 0600 files are readable only by the service user or local controller;
private directories use mode 0700. The bind-mounted database parent
permits traversal to PostgreSQL's private data directory.

PostgreSQL local and AAA logins use SCRAM-SHA-256. Its operating-system
administrator uses local peer authentication. The migration owner,
FreeRADIUS, provisioning and reporting roles have different grants.
FreeRADIUS may read lab CHAP material and call the scoped authorization,
accounting, and audit functions. Provisioning and reporting cannot read
subscriber passwords.

CHAP-MD5 requires usable known-good password material on the server.
radcheck contains Cleartext-Password records for synthetic lab accounts.
This is independent of PostgreSQL's SCRAM login verifiers. Raw RADIUS
or PPP authentication captures, daemon debug traces, PostgreSQL exports,
backups and recovered secrets need restricted storage outside Git.
FreeRADIUS verbose authentication logging is disabled by default.

Rotation audits and pending-action records contain only public state and
the operation result. The previous subscriber credential is never stored
for retry. The signed readiness request uses no subscriber secret.
Authenticate-Only diagnostics are separate from admission and create
no persistent diagnostic or accounting row.

## Stage 09 journals and service evidence

Keep runtime config files at 0600 and their private directories at 0700.
The controller supplies private ACL and NAS material over stdin and stores
only owned instance, circuit, Class and allocation identifiers in its
recovery journal. Do not publish diagnostic captures or raw PPP/RADIUS
traffic. The synthetic CHAP credential limitation remains. The repository
does not claim encrypted RADIUS transport or DAE Message-Authenticator
support from the pinned NAS.

## Private source and optional registry reads

Authenticate GitHub CLI with `gh auth login` or use a repository-authorized
SSH key and the SSH clone URL. A fine-grained token for read-only checkout
needs Contents read to this repository. Request Actions or Pull requests
read access only when checking those records. Keep credentials out of clone
URLs, arguments, shell history and reports.

The candidate builds images locally. For authorized reads from an existing
private GHCR registry, use an approved credential helper or supply the
secret via standard input to `docker login ghcr.io --password-stdin` with the
registry username. Use package read access and required organization SSO.
See the [private checkout quickstart](../deployment/quickstart.md).
