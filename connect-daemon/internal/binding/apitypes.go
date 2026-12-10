package binding

// The types below are the parts of the Connect API objects the Writer sends
// and reads. They mirror connect.datumapis.com/v1alpha1 as the controller
// defines it in connect-controller/api/v1alpha1. That package is not
// imported: it would bring controller-runtime and the Kubernetes libraries
// into the daemon. TestAPITypesMatchController checks the JSON names here
// against the controller's source so the two cannot drift apart unnoticed.

const (
	// connectorKind, bindingKind and their apiVersion are the TypeMeta of
	// the objects the Writer creates.
	connectorKind = "Connector"
	bindingKind   = "ConnectNetworkBinding"
	// connectorTransport is the transport a ConnectorClass must advertise for
	// this daemon's Connector, ConnectorClassSpec.Transports.
	connectorTransport = "masque-v1"
	// networkingAPI is the group and version of the project's Network.
	networkingAPI = "networking.datumapis.com/v1alpha"
)

// connectorSpec is ConnectorSpec. The Rust daemon also sets Endpoint and
// RelayURLs, its iroh address; this daemon has no iroh endpoint, so it sends
// neither.
type connectorSpec struct {
	ClassRef  string   `json:"classRef"`
	PublicKey string   `json:"publicKey"`
	Endpoint  string   `json:"endpoint,omitempty"`
	RelayURLs []string `json:"relayURLs,omitempty"`
}

// connectorObject is a Connector as the Writer creates and reads it. Status
// is a pointer so a created object sends none.
type connectorObject struct {
	APIVersion string        `json:"apiVersion,omitempty"`
	Kind       string        `json:"kind,omitempty"`
	Metadata   objectMeta    `json:"metadata"`
	Spec       connectorSpec `json:"spec"`
	Status     *struct {
		Conditions []condition `json:"conditions"`
	} `json:"status,omitempty"`
}

func (c *connectorObject) conditions() []condition {
	if c.Status == nil {
		return nil
	}
	return c.Status.Conditions
}

// connectorClassList is ConnectorClassList, cluster scoped.
type connectorClassList struct {
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			Transports []string `json:"transports"`
		} `json:"spec"`
		Status struct {
			Conditions []condition `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

// bindingSpec is ConnectNetworkBindingSpec.
type bindingSpec struct {
	NetworkRef   string `json:"networkRef,omitempty"`
	GatewayRef   string `json:"gatewayRef"`
	ConnectorRef string `json:"connectorRef"`
}

// newBindingSpec is bindingSpec and the optional preferredLocation a new
// binding is created with: the Location the gateway's measured connection time
// is least to. It is kept apart from bindingSpec so the check against the
// controller's types (TestAPITypesMatchController) holds for a control plane
// that does not have the field yet; TestPreferredLocationMatchesController
// checks it once the controller source has it.
type newBindingSpec struct {
	NetworkRef        string `json:"networkRef,omitempty"`
	GatewayRef        string `json:"gatewayRef"`
	ConnectorRef      string `json:"connectorRef"`
	PreferredLocation string `json:"preferredLocation,omitempty"`
}

// newBinding is a ConnectNetworkBinding as the Writer creates it.
type newBinding struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   objectMeta     `json:"metadata"`
	Spec       newBindingSpec `json:"spec"`
}

// bindingPatch is the JSON merge patch that sets a binding's
// preferredLocation. The resourceVersion makes the API refuse it with a 409
// when the binding changed since it was read.
type bindingPatch struct {
	Metadata struct {
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Spec struct {
		PreferredLocation string `json:"preferredLocation"`
	} `json:"spec"`
}

// deleteOptions is the DeleteOptions body of a preconditioned delete.
type deleteOptions struct {
	APIVersion    string `json:"apiVersion"`
	Kind          string `json:"kind"`
	Preconditions struct {
		UID             string `json:"uid"`
		ResourceVersion string `json:"resourceVersion"`
	} `json:"preconditions"`
}

// statusBody is the part of a Kubernetes Status response the Writer reads
// from a refusal: the message, for a quota denial, and the reason and field
// paths of a validation failure. Nothing else of the body is kept, because
// an API server can echo rejected values there.
type statusBody struct {
	Message string `json:"message"`
	Reason  string `json:"reason"`
	Details struct {
		Causes []struct {
			Field string `json:"field"`
		} `json:"causes"`
	} `json:"details"`
}
