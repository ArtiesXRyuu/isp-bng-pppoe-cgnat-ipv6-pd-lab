# Management firewall

`automation.session_policy` renders the interface, IPv4 source and destination,
transport, port and direction from the inventory. It installs on existing owned
namespaces during deployment. The default denies other management traffic after
the Stage 02 management ingress and egress constraints. Trusted provider and service namespaces can use ICMP echo for health checks.
HOST and CPE management traffic is denied.

Each authorized NAS has separate UDP 1812 and 1813 buckets at 100 packets/s with
a 200-packet burst. The limits supplement the separate RADIUS secrets and SQL
authorization.
