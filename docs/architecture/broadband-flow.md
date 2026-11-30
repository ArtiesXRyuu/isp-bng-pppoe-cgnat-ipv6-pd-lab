# Broadband protocol flow

1. The CPE starts PPPoE discovery on its untagged access port. ASW tags the circuit, and AGG preserves the S-VLAN/C-VLAN path to the active Accel-PPP BNG. Discovery leads to LCP, CHAP and IPCP. [Layer 2](l2-access.md) · [PPPoE](../protocols/pppoe.md)
2. The BNG submits authentication and circuit/NAS metadata to FreeRADIUS. PostgreSQL backs policy, active NAS admission and Start, Interim and Stop accounting. RADIUS Class correlates admitted state, allocation and later policy changes. [AAA](../operations/aaa.md) · [Accounting](../operations/accounting.md)
3. For IPv4 the CPE translates its private LAN to shared IPv4. CGN authorizes Class-bound timed grants and uses fixed external port blocks. EDGE forwards approved simulated prefixes to transit. [NAT444](nat444.md)
4. IPv6CP enables the PPP link-local path. DHCPv6-PD leases a /56 from the serving BNG's /49. The CPE uses a /64 on its routed LAN, and EDGE routes native IPv6 through transit. [DHCPv6-PD](../protocols/dhcpv6-pd.md) · [Dual stack](dual-stack.md)
5. EDGE and UPSTREAM exchange IPv4 and IPv6 routes in AS65001 and AS65002 using scoped prefix policy. Accel and tc enforce the subscribed plan, and audited CoA operates on the current generation. [Routing and QoS](routing-qos.md)
6. Access rules constrain VLAN and circuit use. Firewall policy protects management and subscriber isolation. Recovery fences the old BNG owner and admits new sessions to the designated owner. [Security and recovery](security-resilience.md)
7. The optional full NMS consumes operational snapshots. Prometheus scrapes exporter metrics and Grafana presents them with internal listeners. Subscriber forwarding is independent of monitoring availability. [Telemetry](observability.md) · [Monitoring operations](../operations/monitoring.md)

The [addressing map](../addressing.md) and [inventory](../../topology/inventory.yml) define exact prefixes, interfaces and VLANs.
