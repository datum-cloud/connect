//go:build !unix

package binding

import "errors"

// readOwnerOnly refuses every file: the owner and mode checks need Unix.
func readOwnerOnly(path string) ([]byte, fileStamp, error) {
	return nil, fileStamp{}, invalidFile("credentials files need a Unix daemon")
}

func statStamp(string) (fileStamp, error) {
	return fileStamp{}, errors.New("binding: credentials files need a Unix daemon")
}

func checkPrivateDir(string) error {
	return errors.New("binding: credentials files need a Unix daemon")
}
