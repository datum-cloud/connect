# Workloads joining by token

With `--workload-identity-renderer`, the controller lets workloads join a network with the token their own platform gives them. A project registers the token's issuer and writes an NSO `NetworkAccessRule`, in the network's namespace, that names the issuer, the network and the claims a token must have. The controller decides which rules count, and delivers each network's settings through the Karmada hub to Galactic's gateways, which check every token themselves.

It is off by default. When on, it reacts to a change in a rule or an issuer at once, and checks everything else, such as placements and address claims, every 30 seconds, or sooner while a Location is waiting for either.

## Turning it on

| Flag                              | Value                                                                                                                                                                                                     |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--workload-identity-renderer`    | Turns it on. It needs `--gateway-demand`                                                                                                                                                                  |
| `--workload-identity-locations`   | Required: the Locations whose cells accept these settings, separated by commas, or `*` alone for every one. The controller refuses to start with none                                                     |
| `--workload-identity-provider`    | Galactic's `EdgeProvider`, `masque` by default                                                                                                                                                            |
| `--workload-identity-max-key-age` | How long after an issuer's keys were last fetched its rules still count, `26h` by default. It must be longer than the issuer controller's `--workload-identity-issuer-key-set-grace`, 24 hours by default |

The base manifest fills the first two from the environment variables `ENABLE_WORKLOAD_IDENTITY_RENDERER` and `WORKLOAD_IDENTITY_LOCATIONS`. An overlay sets those by name and leaves the argument list alone.

In this order:

1. NSO, with the `NetworkAccessRule` type and its admission policy. Exempt the type from pruning first, or a rollback takes every project's rules away, and rolling forward may bring them back in force.
2. Galactic, in each cell: the `NetworkWorkloadIdentity` type, and `--workload-identity` on the grant authority and the provider. The type goes on the hub as well.
3. This bundle's hub admission policy and role.
4. In each project, the access the controller's identity needs: to get, list and watch `workloadidentityissuers` and `networkaccessrules`, and to get, update and patch `networkaccessrules/status`. They are in `config/base/rbac/role.yaml`.
5. The controller, with the flags above.

To turn a Location off, take it off `--workload-identity-locations` and wait until its `NetworkWorkloadIdentity` objects have left the hub. That takes about 12 minutes, or up to 26 hours if the hub lists no cell for them. If a listed cell never answers, they stay until it does. Only then turn the cell off.

Turning the renderer off removes nothing. Gateways stop admitting workloads an hour later, and sessions already open run until their tokens expire. A network that has addresses can't be deleted while the renderer is off, since nothing gives them back. Turn it on again, or, once 26 hours have passed, delete the network's claims by hand.

## What it reports

- **On each rule,** the `Accepted` condition says whether the rule counts for its current generation, and why not. It never says where the settings have been applied.
- **On each gateway placement,** `status.workloadJoin` holds the audience and network selector a workload needs. The `WorkloadIdentityProgrammed` condition says whether the Location applies the network's current settings.

Two rules that would otherwise count for one issuer and network are both left out, as `ConflictingRules`. To recover, disable or delete all but one. If the one left says `ConflictingRules`, edit it, or disable and enable it: removing the others isn't enough. If its conflict was never recorded, it may admit again by itself. So a conflict isn't a way to revoke access. For that, disable or delete the rule.

## Addresses

Each network that admits someone gets two `/96`s at each Location, claimed from the IPAM service in the class workloads already use: one for the workloads' sessions, one for the gateway. The controller gives them back itself, 10 minutes after every cell the settings were placed in has removed them, so that the last sessions have ended. If a cell never answers, or the hub lists none, or is moving the settings between cells, one it can't reach may still use them. The addresses are then kept for 26 hours after the settings were last refreshed, when no session can be left.

So deleting a network that workloads could join takes at least 10 minutes, and up to 26 hours if a cell can't be reached: NSO keeps the network until its range is free. A network created again under the same name waits for its predecessor's addresses to go back.

Three things give addresses back while sessions may still use them. Avoid each while workloads are connected:

- deleting the claims by hand, which carry the label `connect.datum.net/workload-network-uid`
- deleting the network's namespace
- replacing a Location's gateway cell. Turn the Location off first, and leave Karmada's `Failover` feature off, as it is by default: once the settings are in another cell, nothing on the hub names the first one

If a claim is replaced by one unlike the controller's, the network keeps its settings, but gateways stop admitting within the hour.

## When something can't be read

The controller goes on taking away what it can see is no longer allowed, and adds nothing. It reads the network, its rules and the project's issuers separately, so one that can't be read doesn't hide a change to another: disabling or deleting a rule ends its sessions while the network can't be read, and so does disabling an issuer. A change to something that can't be read takes effect once it can be. If the address service can't be read, the settings already delivered are only reduced, and a network not delivered yet waits. Gateways stop admitting an hour after the last full pass.

## When a project stops using Connect

Its settings are withdrawn and its addresses given back before the project is let go, which takes at least 10 minutes. A cell that never answers can hold that up for at most 26 hours, when no session can be left. The disabled object then stays on the hub until the cell returns. Settings that can't be read hold it until an operator deletes the object. Do that only once 26 hours have passed since the settings were withdrawn, since it also gives their addresses back.

## Which issuers a rule can use

A rule counts only if the controller can tell that it admits one customer. It reads that from the issuer's exact address:

| Issuer                                                                                                                                     | What the rule must require                                                                  |
| ------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------- |
| A listed one that signs for many customers, such as GitHub Actions or GitLab.com                                                           | A claim that names one customer by ID                                                       |
| One a provider gives a single customer: an EKS, AKS or GKE cluster, an Okta custom authorization server, an Auth0 tenant or an AWS account | An exact `/sub`, since the issuer signs for everyone and everything that customer has there |
| Any other                                                                                                                                  | No claim is enough: the rule says `UnsupportedIssuer`                                       |

A listed issuer whose tokens carry no such ID is refused too.

The issuer's signing keys must also come from the issuer. Its `spec.oidc.jwks.source` says where they come from:

| Source        | What happens                                                                                                                                                                                                                                                                                                                                         |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Discovery`   | A rule can use it. The discovery document at the issuer's address names the keys, on any host. It needs zitadel-provider's key fetching, which is off by default. Before turning that on, check that Milo keeps an issuer's `status.keySetSource` and `status.jwksUri`, also after an edit: Connect needs both to tell fetched keys from pasted ones |
| `Inline`      | A rule can use it. The project pastes the keys in, and must paste in new ones before the provider starts signing with them. If the issuer controller is stopped, a key taken out here stays trusted until it runs again. Disable the issuer to withdraw it without waiting for the issuer controller. Gateways act when they receive the update      |
| `ExplicitURL` | The rule says `UnsupportedKeySource`, even at an address in the table above. The URL can change hands, and its next holder could sign tokens for the issuer                                                                                                                                                                                          |

Changing an issuer that workloads use to `ExplicitURL` ends their sessions. After changing it back, the rule counts again once keys from the new source are published.

These may surprise a customer:

- **A custom domain is refused,** even one the project has verified, since a domain can change hands. The customer must use the provider's own address. Auth0 puts the domain a token was requested on in `iss`. A new Okta server uses the custom domain unless its issuer is set to the Okta URL.
- **Okta's `default` server is refused.** Its address holds only the organization's name, and Okta doesn't say whether an old name can go to someone else. A custom authorization server's address also holds that server's own ID.
- **An exact `/sub` admits that principal from anywhere in the issuer,** not from one organization in it. Use an application made for this alone. Name the application too, with `/cid` for Okta or `/client_id` for Auth0, and `/org_id` where access is meant for one Auth0 organization.

A rule that counts isn't proof that a token gets in. The gateway also needs its own audience and a `jti` in each token, and a lifetime within the issuer's `maxTokenLifetime`. The audience is in `status.workloadJoin` on the gateway placement. It differs at each Location, so a project whose gateways are at two Locations needs two:

| Provider | What the customer sets                                                                                                                                                                                                          |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Okta     | Each Location's audience on the custom authorization server. The token request names the one it wants in `resource`, unless it is the server's default                                                                          |
| Auth0    | An API for each Location, with the audience as its identifier. On it, the RFC 9068 token profile, since the default one has no `jti`, and a shorter token lifetime than its default of 24 hours, or a longer `maxTokenLifetime` |
| AWS      | RS256 and the Location's audience, when requesting the token                                                                                                                                                                    |

No token from Okta, Auth0 or AWS has been tested against a gateway yet. Google's address is listed, so a rule on it can count, but by Google's documentation a service account's token has no `jti`, and a gateway refuses it.

A gateway holds one rule for each issuer on a network, so a rule with one exact subject lets in one application, role or service account.

The list is `SharedIssuers` in `internal/workloadidentity/rules.go`, with how to decide what belongs on it. The addresses of single customers' issuers are `dedicatedIssuers`, beside it.
