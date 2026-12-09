//go:build !linux

package helper

// NewKernelBackend is not implemented on this platform.
func NewKernelBackend(stateDir string) (Backend, error) {
	return nil, unsupportedOS("creating TUN interfaces")
}
