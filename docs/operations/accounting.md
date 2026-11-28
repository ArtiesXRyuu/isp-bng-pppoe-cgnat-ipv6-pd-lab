# RADIUS accounting

Accepted sessions receive a random 128-bit Class token tied to the username,
NAS, terminal and NAS session ID in PostgreSQL. Accel-PPP echoes Class into
accounting. The SQL ingress combines this admission identity with source IP,
CPE MAC, and the assigned IPv4 range. Acct-Session-Id can repeat across NAS
devices and after a NAS restart. Class separates those records and also
separates later sessions that reuse an address.

The PostgreSQL schema keeps the FreeRADIUS 3.2 radacct and radpostauth
contracts and adds NAS identity. Start, Interim-Update and Stop record
UTC timestamps. The timestamp uses Event-Timestamp when available and the
receipt time adjusted for Acct-Delay-Time otherwise. Interim updates and
Stops use the same session row. Counters are absolute values reconstructed
from the 32-bit octets and gigawords. The database keeps maxima instead of
adding repeated values. Counter decreases are treated as stale or reset
observations and do not reduce stored totals. A lower counter after a reset
can understate traffic until the NAS counter exceeds its previous maximum.

Repeated Stop preserves the first observed Stop. A delayed Start can fill
the start of a closed record. Delayed Interim-Update cannot reopen one.
An interrupted session with no received Stop stays open and becomes stale.
NAS Accounting-On and Accounting-Off are acknowledged without fabricating
per-session Stops. During SQL failure the server suppresses
Accounting-Response so the NAS can observe the failure and retry.

Stage 06 CGNAT events should use NAS identity, accounting session ID, Class
or unique row ID, assigned subscriber IPv4 and the UTC time interval. IP alone
is unsuitable when addresses are reassigned. Stage 07 can add correlated
IPv6-PD records through the existing schema extension point.
