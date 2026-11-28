# ADR 0004 — SQL authority and ingress circuit identity

Stage 05 uses the existing lab lifecycle and adds FreeRADIUS and PostgreSQL
image targets. The inventory seeds circuit and profile intent. PostgreSQL
owns running subscriber status and plans. Accel-PPP's radius module replaces
the Stage 04 local pwdb. A failed backend closes new admission.

The pinned NAS sends its actual VLAN terminal as Called-Station-Id with
called-sid=ifname. NAS-Port-Id names the instantiated PPP interface.
RADIUS authorization requires the trusted NAS source, declared identity
and terminal together with the subscriber and station identity.

Class provides an admission-specific accounting key across retransmissions
and address reuse. Accounting stays persistent across default destroy.
Dynamic Authorization uses separate keys and requires live NAS and SQL
correlation. The CPE cleanup contract continues across the cutover.
