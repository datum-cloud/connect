# Workloads joining by token

With `--workload-identity-renderer`, the controller lets workloads join a network with the token their own platform gives them. A project registers the token's issuer and writes an NSO `NetworkAccessRule`, in the network's namespace, that names the issuer, the network and the claims a token must have. The controller decides which rules count, and delivers each network's settings through the Karmada hub to Galactic's gateways, which check every token themselves.

It is off by default. When on, it reacts to a change in a rule or an issuer at once, and checks everything else, such as placements and address claims, every 30 seconds, or sooner while a Location is waiting for either.

## Turning it on

| Flag                            | Value                                                                                                                                                 |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--workload-identity-renderer`  | Turns it on. It needs `--gateway-demand`                                                                                                              |
| `--workload-identity-locations` | Required: the Locations whose cells accept these settings, separated by commas, or `*` alone for every one. The controller refuses to start with none |
| `--workload-identity-provider`  | Galactic's `EdgeProvider`, `masque` by default                                                                                                        |

The base manifest fills the first two from the environment variables `ENABLE_WORKLOAD_IDENTITY_RENDERER` and `WORKLOAD_IDENTITY_LOCATIONS`. An overlay sets those by name and leaves the argument list alone.

In this order:

1. NSO, with the `NetworkAccessRule` type and its admission policy. Exempt the type from pruning first, or a rollback takes every project's rules away, and rolling forward may bring them back in force.
2. Galactic, in each cell: the `NetworkWorkloadIdentity` type, and `--workload-identity` on the grant authority and the provider. The type goes on the hub as well.
3. This bundle's hub admission policy and role.
4. The controller, with the flags above.

To turn a Location off, take it off `--workload-identity-locations` and wait until its `NetworkWorkloadIdentity` objects have left the hub, which takes a little over two minutes. Only then turn the cell off.

Turning the renderer off removes nothing. Gateways stop admitting workloads an hour later, and sessions already open run until their tokens expire.

## What it reports

- **On each rule,** the `Accepted` condition says whether the rule counts for its current generation, and why not. It never says where the settings have been applied.
- **On each gateway placement,** `status.workloadJoin` holds the audience and network selector a workload needs. The `WorkloadIdentityProgrammed` condition says whether the Location applies the network's current settings.

Two rules that would otherwise count for one issuer and network are both left out, as `ConflictingRules`. To recover, disable or delete all but one. If the one left says `ConflictingRules`, edit it, or disable and enable it: removing the others isn't enough. If its conflict was never recorded, it may admit again by itself. So a conflict isn't a way to revoke access. For that, disable or delete the rule.

## Addresses

Each network that admits someone gets two `/96`s at each Location, claimed from the IPAM service in the class workloads already use: one for the workloads' sessions, one for the gateway. They are given back once every cell has removed the network's settings. The last sessions end within seconds of that, and the IPAM service holds each range for its class's retention lease, so no other new claim gets it meanwhile. Set a retention lease on that class, or on its pool: over a class that deletes its blocks, the service refuses the claims without one. If a claim is replaced by one the controller didn't make, the network keeps its settings, but gateways stop admitting within the hour.

## When something can't be read

The controller goes on taking away what it can see is no longer allowed, and adds nothing. If NSO is down, disabling an issuer still ends its sessions. If the issuers can't be read, disabling a rule still does. Gateways stop admitting an hour after the last full pass.

## When a project stops using Connect

Its settings are withdrawn and its addresses given back before the project is let go. A cell that never answers can hold that up for at most 26 hours, when no session can be left. The disabled object then stays on the hub until the cell returns. Settings that can't be read hold it until an operator deletes the object.

## Shared issuers

Some issuers sign tokens for many customers under one address. A rule on one the controller knows, such as GitHub Actions or GitLab.com, must require a claim that names one customer by ID. The list is `SharedIssuers` in `internal/workloadidentity/rules.go`, with how to decide what belongs on it. An issuer missing from it is only as safe as its rules' claims.
