//go:build !unix

package binding

import "errors"

// readOwnerOnly refuses every file: the owner and mode checks need Unix.
func readOwnerOnly(path string) ([]byte, fileStamp, error) {
	return nil, fileStamp{}, invalidFile("credentials files need a Unix daemon")
}

// readTokenCopy finds no copy: without a readable credentials file there is
// nothing to use one for.
func readTokenCopy(string) ([]byte, error) { return nil, errNoCopy }

func statStamp(string) (fileStamp, error) {
	return fileStamp{}, errors.New("binding: credentials files need a Unix daemon")
}

func checkPrivateDir(string) error {
	return errors.New("binding: credentials files need a Unix daemon")
}

func writeOwnerOnly(string, []byte) error {
	return errors.New("binding: credentials files need a Unix daemon")
}
