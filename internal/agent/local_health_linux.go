package agent

import (
	"encoding/json"
	"io"
	"os"
	"syscall"
)

// Only the locally installed collector can authorize measurements. No network
// input is ever used to choose a file, process or command.
func localHealth() json.RawMessage {
	f, err := os.OpenFile("/run/askio-health/snapshot.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, 32769))
	if err != nil || len(b) > 32768 || !json.Valid(b) {
		return nil
	}
	return b
}
