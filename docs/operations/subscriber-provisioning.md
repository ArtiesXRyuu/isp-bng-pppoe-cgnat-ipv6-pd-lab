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
the CLI reports them as having no assigned access circuit. A duplicate
add or an update that affects no account fails before writing a success
audit entry. Circuit assignments remain operator-managed inventory.
The opt-in test bindings expire and leave the underlying assignments
untouched.

Password rotation changes SQL first and saves a durable credential-refresh
action. The controller writes the new secret atomically to the owned CPE.
A signed Authenticate-Only test verifies the new credential and rejects
the old one when it is available in the same operation. The previous
credential is held only in process memory and is unavailable on retry.
An established PPP session continues. Managed reconnects reread SQL.
A failed CPE write is retried from the current SQL secret.

Suspension atomically saves a pending Disconnect and the new status.
A retry is pinned to the first verified Class, and cannot retarget a
replacement session. Activation cancels a pending suspension action.
Inspect and retry pending work through the owned instance.

    scripts/subscriberctl reconcile SUB-001 --apply
