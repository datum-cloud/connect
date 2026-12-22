package v1alpha1

// Step conditions of a managed gateway in gateway-demand mode. Each
// ConnectGatewayPlacement carries the four for its Location, and the
// ConnectGateway carries the same four summed over its placements. A step that
// is not done is False, with a reason and a message that say what it waits
// for or why it failed. lastTransitionTime is when the step last changed, so
// the times of the four show which step a slow start spent its time in.
const (
	// ConditionCertificateIssued is True once the TLS certificate for the
	// placement's hostname is issued.
	ConditionCertificateIssued = "CertificateIssued"
	// ConditionDNSPublished is True once the hostname's address records are
	// programmed.
	ConditionDNSPublished = "DNSPublished"
	// ConditionDelivered is True once the gateway request and its certificate
	// are placed at the Location.
	ConditionDelivered = "Delivered"
	// ConditionServing is True once the Location reports that it serves the
	// gateway with the delivered certificate.
	ConditionServing = "Serving"
)

// GatewayStepConditions lists the step conditions in the order a client
// should report them: the first one that is not True is the step the gateway
// is on.
var GatewayStepConditions = []string{ConditionCertificateIssued, ConditionDNSPublished, ConditionDelivered, ConditionServing}

// ConditionWorkloadIdentityProgrammed, on a gateway placement, is True once
// the Location applies the network's current workload identity settings, so
// workloads an accepted rule admits can join there. It isn't a step of the
// gateway's start: a gateway is Ready without it.
const ConditionWorkloadIdentityProgrammed = "WorkloadIdentityProgrammed"
