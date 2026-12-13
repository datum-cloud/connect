package endpoints

// EndpointNameOf returns the reservation a hub or service-project object is
// named after: the name itself, or the name followed by "-" and a suffix, as
// the request, its policy, the authorized keys and their policies are. The
// second result is false for any other name. It lets a watch of those objects
// find the endpoint with one read instead of listing them all.
func EndpointNameOf(name string) (string, bool) { return endpointOf(name) }
