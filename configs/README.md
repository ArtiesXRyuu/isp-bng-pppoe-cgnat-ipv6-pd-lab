# Runtime access configuration

The tracked configuration source is [the central inventory](../topology/inventory.yml).
`make access-config PROFILE=smoke` or `PROFILE=full` generates
`generated/<profile>/access.yml` with the switch and trunk plans and
`generated/<profile>/bng/vlan-map.yml` with the termination contract. The
lifecycle uses the same planner on the deployment's recorded inventory.
Generated files are ignored by Git. The VLAN map is a Stage 04 input, and
currently starts no service.
