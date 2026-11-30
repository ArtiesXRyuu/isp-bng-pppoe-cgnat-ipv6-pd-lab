# Acceptance matrix

Validated against `tests/matrix.yml`.

| ID | Profile | Environment | Witness | Coverage |
| --- | --- | --- | --- | --- |
| F01 | both | static | `Makefile::check-config` | IMPLEMENTED |
| F02 | both | static | `tests/unit/test_inventory.py::unit` | IMPLEMENTED |
| F03 | both | static | `Makefile::check-ci` | IMPLEMENTED |
| F04 | both | static | `tests/unit::unit` | IMPLEMENTED |
| C01 | both | build | `automation/images.py::validate-build` | IMPLEMENTED |
| C02 | both | kernel | `tests/integration/test_lifecycle.py::test_smoke_lifecycle` | IMPLEMENTED |
| C03 | both | host | `automation/runtime.py::preflight` | IMPLEMENTED |
| C04 | both | kernel | `tests/integration/test_lifecycle.py::test_smoke_lifecycle` | IMPLEMENTED |
| C05 | both | kernel | `tests/integration/test_lifecycle.py::test_smoke_lifecycle` | IMPLEMENTED |
| L01 | both | kernel | `tests/integration/test_vlan.py::test_vlan_profiles` | IMPLEMENTED |
| L02 | both | kernel | `tests/integration/test_vlan.py::test_vlan_profiles` | IMPLEMENTED |
| L03 | full | kernel | `tests/integration/test_vlan.py::test_vlan_profiles` | IMPLEMENTED |
| L04 | both | kernel | `tests/integration/test_vlan.py::test_vlan_profiles` | IMPLEMENTED |
| L05 | both | kernel | `tests/integration/test_vlan.py::test_vlan_profiles` | IMPLEMENTED |
| P01 | both | kernel | `tests/integration/test_pppoe.py::test_pppoe_runtime` | IMPLEMENTED |
| P02 | both | kernel | `tests/integration/test_pppoe.py::test_pppoe_runtime` | IMPLEMENTED |
| P03 | both | kernel | `tests/integration/test_pppoe.py::test_pppoe_runtime` | IMPLEMENTED |
| P04 | both | kernel | `tests/integration/test_pppoe.py::test_pppoe_runtime` | IMPLEMENTED |
| P05 | both | kernel | `tests/integration/test_pppoe.py::test_pppoe_runtime` | IMPLEMENTED |
| A01 | both | kernel | `tests/integration/test_radius.py::test_radius_runtime` | IMPLEMENTED |
| A02 | both | kernel | `tests/integration/test_radius.py::test_radius_runtime` | IMPLEMENTED |
| A03 | both | kernel | `tests/integration/test_accounting.py::test_accounting_runtime` | IMPLEMENTED |
| A04 | both | kernel | `tests/integration/test_radius.py::test_radius_runtime` | IMPLEMENTED |
| A05 | both | kernel | `tests/integration/test_coa.py::test_coa_runtime` | IMPLEMENTED |
| N01 | both | kernel | `tests/integration/test_cgnat.py::test_n01_n02_n03` | IMPLEMENTED |
| N02 | both | kernel | `tests/integration/test_cgnat.py::test_n01_n02_n03` | IMPLEMENTED |
| N03 | both | kernel | `tests/integration/test_cgnat.py::test_n01_n02_n03` | IMPLEMENTED |
| N04 | both | kernel | `tests/integration/test_cgnat.py::test_n04_egress_isolation_and_stale_revoke` | IMPLEMENTED |
| N05 | both | kernel | `tests/integration/test_cgnat.py::test_n05_accounting_start_flow_stop_and_lookup` | IMPLEMENTED |
| V01 | both | kernel | `tests/integration/test_ipv6_pd.py::test_v01_real_ppp_ipv6cp_and_dhcpv6_exchange` | IMPLEMENTED |
| V02 | both | kernel | `tests/integration/test_ipv6_pd.py::test_v02_prefix_uniqueness_slaac_and_normal_suspension` | IMPLEMENTED |
| V03 | both | kernel | `tests/integration/test_dual_stack.py::test_v03_actual_native_ipv6_service_and_pmtu` | IMPLEMENTED |
| V04 | both | kernel | `tests/integration/test_ipv6_pd.py::test_v04_actual_renew_rebind_and_process_recovery` | IMPLEMENTED |
| V05 | both | kernel | `tests/integration/test_dual_stack.py::test_v05_concurrent_ipv4_and_ipv6_with_wrong_prefix_denial` | IMPLEMENTED |
| R01 | full | kernel | `tests/integration/test_bgp.py::test_r01_live_bgp_ribs_fibs_and_owned_host_forwarding` | IMPLEMENTED |
| R02 | full | kernel | `tests/integration/test_bgp.py::test_r02_actual_origin_and_rejection` | IMPLEMENTED |
| R03 | full | kernel | `tests/integration/test_bgp.py::test_r03_link_withdrawal_and_actual_recovery` | IMPLEMENTED |
| R04 | full | kernel | `tests/performance/test_qos.py::test_r04_rate_matrix_and_aggregate_qos` | PARTIAL COVERAGE |
| R05 | full | kernel | `tests/performance/test_qos.py::test_r05_coa_changes_both_directions_and_restores` | PARTIAL COVERAGE |
| S01 | full | kernel | `tests/security/test_security_runtime.py::test_s01_ordinary_hosts_cannot_forward_to_another_subscriber` | IMPLEMENTED |
| S02 | full | kernel | `tests/security/test_security_runtime.py::test_s02_normal_dual_stack_delivery_and_session_evidence` | IMPLEMENTED |
| S03 | full | kernel | `tests/resilience/test_bng_reconnect.py::test_s03_s04_reconnect_and_failback` | IMPLEMENTED |
| S04 | full | kernel | `tests/resilience/test_bng_reconnect.py::test_s03_s04_reconnect_and_failback` | IMPLEMENTED |
| S05 | full | kernel | `tests/security/test_security_runtime.py::test_s05_runtime_privilege_inventory` | PARTIAL COVERAGE |
| M01 | full | kernel | `tests/integration/test_monitoring.py::test_owned_full_exercise_session_and_alert` | PARTIAL COVERAGE |
| M02 | full | kernel | `tests/integration/test_monitoring.py::test_owned_full_exercise_session_and_alert` | IMPLEMENTED |
| M03 | full | kernel | `tests/integration/test_monitoring.py::test_owned_full_exercise_session_and_alert` | IMPLEMENTED |
| M04 | full | kernel | `tests/integration/test_monitoring.py::test_owned_full_exercise_session_and_alert` | IMPLEMENTED |
| M05 | full | kernel | `tests/integration/test_monitoring.py::test_owned_full_exercise_nat_pd_and_operational_evidence` | PARTIAL COVERAGE |
| T01 | both | static | `tests/unit::check-test-matrix` | IMPLEMENTED |
| T02 | both | kernel | `tests/integration/test_lifecycle.py::test_smoke_lifecycle` | IMPLEMENTED |
| T03 | full | kernel | `tests/resilience/test_bng_reconnect.py::test_s03_s04_reconnect_and_failback` | IMPLEMENTED |
| T04 | both | host | `automation/validation.py::validate-smoke` | IMPLEMENTED |
| T05 | full | kernel | `tests/performance/test_scale.py::test_scale_runtime` | PARTIAL COVERAGE |
| Z01 | both | kernel | `tests/integration/test_lifecycle.py::test_release_chain` | IMPLEMENTED |
| Z02 | both | kernel | `tests/integration/test_lifecycle.py::test_smoke_lifecycle` | IMPLEMENTED |
| Z03 | both | host | `automation/reporting/cli.py::release` | IMPLEMENTED |
| Z04 | both | build | `automation/release_candidate.py::verify` | IMPLEMENTED |
| Z05 | both | userspace | `automation/reporting/manifest.py::shareable` | IMPLEMENTED |
