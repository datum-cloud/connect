# Staging responder fixture

Use only in the dedicated staging test Project through its project-scoped API. These files are not a deployment root. Never apply the directory. Confirm the Project UID and gateway's Network reference first. Use a unique test Network name in both files if the gateway permits it.

Use create-only requests. If `default/default` already exists, stop: do not patch it, adopt it or delete it. Confirm the test owner and a hard teardown deadline before creation; keep a cleanup operator available until completion. Record the Project UID, deadline and each created resource UID outside the repository. Stop if the approved staging window is too short for setup and teardown.

Create the Network before the Workload. Verify actual internet egress is disabled, private IPv6 allocation, absence of external addresses, the expected Location, and exactly one ready instance. Check the Compute-owned hub binding and cell VPC before configuring reachability. No application listener is intended; a reply depends on guest ICMPv6 handling, authorized routes and the return path. Only an authenticated client echo through the gateway proves connectivity.

The single placement requests one instance without autoscaling metrics or a maximum. Compute treats this as fixed-size; adding a maximum alone is rejected. Stop if observed desired replicas exceed one.

At the deadline or on failure, delete the created Workload using its recorded UID as a deletion precondition. Verify instances, interface claims and their allocations have been released. Delete the Network with its UID precondition only after confirming no other consumer depends on it; otherwise leave it for the owner. Do not remove finalizers to force cleanup.
