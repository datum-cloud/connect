//go:build !linux && !darwin

package helper

// NewKernelBackend is not implemented on this platform.
func NewKernelBackend(stateDir string) (Backend, error) {
	return nil, unsupportedOS("creating TUN interfaces")
}
