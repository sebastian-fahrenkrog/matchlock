package vm

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGuestHardeningKernelArg(t *testing.T) {
	tests := []struct {
		name       string
		privileged bool
		allowSudo  bool
		want       string
	}{
		{"default", false, false, ""},
		{"allow sudo", false, true, " matchlock.allow_sudo=1"},
		{"privileged", true, false, " matchlock.privileged=1"},
		{"privileged supersedes allow sudo", true, true, " matchlock.privileged=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, GuestHardeningKernelArg(tt.privileged, tt.allowSudo))
		})
	}
}
