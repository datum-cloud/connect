# Reflecting member capacity (inactive by default)

This Karmada interpreter projects the member observer's status into Work status. It does not aggregate into the source request or install a controller, credentials or permissions. `verifyReflectedCapacity` checks the projected result; it is intentionally **not invoked by the provisioning reconciler**. A positive result means only shared backend capacity. No certificate, registration, DNS record, grant or Ready condition follows from it.

## Provenance in Karmada v1.19.0

- [`CreateOrUpdateWork`](https://github.com/karmada-io/karmada/blob/v1.19.0/pkg/controllers/ctrlutil/work.go) copies the template UID into `resourcetemplate.karmada.io/uid` before pruning. The [binding controller](https://github.com/karmada-io/karmada/blob/v1.19.0/pkg/controllers/binding/common.go) attaches the binding permanent ID; [Work dispatch](https://github.com/karmada-io/karmada/blob/v1.19.0/pkg/util/work.go) attaches the Work permanent ID. Neither is a member UID.
- The [status controller](https://github.com/karmada-io/karmada/blob/v1.19.0/pkg/controllers/status/work_status_controller.go) passes the observed member object to `ReflectStatus`. The built-in manifest identifier has group/version/kind, ordinal, namespace and name, not the object's UID, generation or authenticated writer. The hook checks member UID/generation against the observer status and takes source and placement identifiers from metadata, never from the capacity assignment.
- Pending, missing or mismatched member status and deletion replace the positive projection. Disappearance or disconnection need not send a final negative event. The verifier returns no capacity at age **>=60s**, on a future timestamp, or after a receipt or placement mismatch. It retains no last-known-good state. It rejects member creations at or before the source creation timestamp (including ambiguous same-second timestamps); recreate the member copy if necessary.

## Hub placement and expiry (not installed)

The private candidate monitor reads the ConnectEndpoint reservation, its request and policy creation receipts, the scoped Location and the Karmada hub. It checks the current scheduler-confirmed ResourceBinding against the source UID and authorized policy placement, requires one eligible target and one applied Work, and matches the Work manifest and its status identifier. It does not contact a member, read credentials or write status.

A new monitor, a changed placement or a read failure discards previous evidence. Even an otherwise valid status must postdate the start of observation of the current placement. The monitor conservatively treats every Cluster or Location resource-version change as a new placement interval. Its timer withdraws the candidate at the original observation time plus 60 seconds, not 60 seconds after the last read. Deployment would require wiring live changes from **all** inputs, terminating and restarting the monitor on watch gaps, and protecting delivery metadata against rebinding. No such wiring or provisioning is enabled here.

## External reporter trust (required before activation)

A matching Work is not proof of who wrote its status. The checked infra base `infrastructure/karmada/agent/base/{deployment,job}.yaml` requests `system:masters` certificates. Do not use these shared credentials as per-cell reporter identity. An operator must independently qualify the effective reporter identity for the selected immutable Cluster UID, bind it to only that cell's execution namespace and `works/status`, and revoke the old identity on replacement. Verify that other members and tenants cannot write the selected status or modify the source, policy, binding, Work spec, interpreter, or trust rules. Enforce member-status admission and exclude pre-enforcement inventory. Alternatively qualify a separately authenticated reporter channel; none is provided here.

Even after reporter qualification, a capacity report is not permission to deliver certificate Secrets, create registrations or publish readiness. Those require independent selected-cell writer qualification, scoped delivery, provider acknowledgements and external probes.
