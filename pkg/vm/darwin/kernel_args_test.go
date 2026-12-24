//go:build darwin

package darwin

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jingkaihe/matchlock/pkg/vm"
)

func TestBuildKernelArgsOverlayPersistent(t *testing.T) {
	b := NewDarwinBackend()
	cfg := &vm.VMConfig{
		ID:                "vm-test",
		CPUs:              1,
		DNSServers:        []string{"8.8.8.8"},
		NoNetwork:         true,
		OverlayEnabled:    true,
		OverlayLowerPaths: []string{"/lower.erofs"},
		OverlayUpperPath:  "/upper.ext4",
	}
	assert.NotContains(t, b.buildKernelArgs(cfg), "matchlock.overlay.persistent")

	cfg.OverlayUpperPersistent = true
	assert.Contains(t, b.buildKernelArgs(cfg), " matchlock.overlay.persistent=1")
}
