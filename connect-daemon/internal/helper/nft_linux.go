//go:build linux

package helper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// nftPaths are where the helper looks for nft, in order. It never searches
// PATH: a fixed absolute path keeps anyone who can change the environment
// from choosing the program that loads root's packet filter.
var nftPaths = []string{"/usr/sbin/nft", "/sbin/nft"}

// nftTimeout bounds one nft call.
const nftTimeout = 10 * time.Second

// maxNftOutput is how much of nft's output an error quotes.
const maxNftOutput = 512

// runNft loads ruleset with nft -f -, which applies a file as one
// transaction: every command in it takes effect or none does. The ruleset
// goes on stdin, so no file and no shell is involved, and argv never
// varies.
func runNft(ruleset string) error {
	path := ""
	for _, candidate := range nftPaths {
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			path = candidate
			break
		}
	}
	if path == "" {
		return fmt.Errorf("helper: nft is not installed at %s; install the nftables package: %w",
			strings.Join(nftPaths, " or "), errors.ErrUnsupported)
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	// A fixed environment keeps the caller's from steering nft.
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		return fmt.Errorf("helper: nft did not finish in %v", nftTimeout)
	}
	if err != nil {
		text := strings.TrimSpace(out.String())
		if len(text) > maxNftOutput {
			text = text[:maxNftOutput] + "..."
		}
		if strings.Contains(text, "Protocol not supported") || strings.Contains(text, "Operation not supported") {
			return fmt.Errorf("helper: the kernel has no nftables support (nf_tables): %s: %w", text, errors.ErrUnsupported)
		}
		return fmt.Errorf("helper: nft: %w: %s", err, text)
	}
	return nil
}
