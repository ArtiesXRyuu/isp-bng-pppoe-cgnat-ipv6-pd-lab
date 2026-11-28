# Subscriber provisioning

The six inventory accounts are seeded with their physical circuits.
SUB-007 and SUB-008 have SQL fixture accounts without assigned access
circuits. The negative harness temporarily lends a test circuit while
checking each fixture. It restores the original binding afterward.

Profiles are Basic (25/5 Mbps), Standard (100/20 Mbps) and Premium
(250/50 Mbps). SQL stores rates in kbit/s and owns account status
and profile once an account exists. Repeated seeding inserts missing
rows while preserving account changes, passwords, and accounting.

    scripts/subscriberctl list --profile smoke
    scripts/subscriberctl status SUB-001 --profile smoke
    scripts/subscriberctl sessions SUB-001 --profile smoke
    scripts/subscriberctl add SUB-009 --plan basic
    scripts/subscriberctl add SUB-009 --plan basic --apply
    scripts/subscriberctl suspend SUB-001 --apply
    scripts/subscriberctl activate SUB-001 --apply
    scripts/subscriberctl plan SUB-001 --plan standard --apply
    scripts/subscriberctl reset-password SUB-001 --apply
    scripts/subscriberctl disconnect SUB-001 --apply

Mutations preview without --apply. Added accounts start suspended and
have no circuit. The managed lab refreshes the CPE credential on an
explicit session connect. Password rotation takes effect on the next
authentication after the CPE receives the rotated secret. The CLI
does not print it. Each state transaction records the operator, account,
operation and prior/current public state. A failed SQL operation rolls
back the state and its audit record.

Suspend blocks new authorization and attempts to disconnect an active
session once live NAS state and a recent accounting record agree. Pending
means the SQL policy was applied and termination evidence is outstanding.
Plan changes use the same live target checks for CoA. Reconnect applies
the current SQL plan when live CoA cannot be verified.
