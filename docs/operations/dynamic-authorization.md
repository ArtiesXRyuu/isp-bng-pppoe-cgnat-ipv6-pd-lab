# Dynamic Authorization

AAA-01 sends RFC 5176 requests to the management-only BNG listener
using a separate per-NAS credential file. The firewall and pinned
Accel-PPP dae-allowed entry both restrict the source to AAA-01. The
sender addresses the NAS and includes NAS-Identifier, NAS-IP-Address,
User-Name, Acct-Session-Id and Framed-IP-Address. The provisioning CLI
requires one live, exact BNG session and one fresh SQL accounting row
before sending.

Requests use a bounded timeout. ACK, NAK, timeout and unverified replies
remain distinct. Disconnect-ACK is followed by checks for the NAS
session, CPE routes and NAT, and Accounting-Stop for the original Class.
A suspended subscriber still needs an independently verified PPP
reconnect denial.

The shaper uses Filter-Id as downstream/upstream in integer kbit/s. On
CoA-ACK the CLI checks Accel-PPP's rate-limit column and the installed
downstream qdisc. The integration suite sends ordinary peer traffic
after the change. Actual rate enforcement requires later bandwidth tests.
When a requested profile change cannot be verified the CLI reports the
reconnect requirement.

The lab policy returns a NAK for unsupported CoA attributes. The
pinned Dynamic Authorization code verifies the standard request
authenticator and has no verified timestamp replay window or universal
Message-Authenticator support on DAE replies. Session targeting limits
stale requests to the original session. Replay within that session is a
remaining limitation. Keep DAE on the isolated management segment.
