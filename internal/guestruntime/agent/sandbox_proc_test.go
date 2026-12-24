//go:build linux

package guestagent

import (
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildSeccompFilter(t *testing.T) {
	filter := buildSeccompFilter()

	// 3 header instructions + N blocked syscalls + 2 return instructions
	blocked, _ := blockedSyscalls()
	expectedLen := 3 + len(blocked) + 2
	assert.Len(t, filter, expectedLen)

	// First instruction: load architecture (offset 4 in seccomp_data)
	assert.Equal(t, uint16(bpfLD|bpfW|bpfABS), filter[0].Code, "first instruction should load arch")
	assert.Equal(t, uint32(4), filter[0].K, "first instruction offset should be 4")

	// Second instruction: check architecture
	assert.Equal(t, uint16(bpfJMP|bpfJEQ|bpfK), filter[1].Code, "second instruction should be arch check jump")

	// Third instruction: load syscall number (offset 0)
	assert.Equal(t, uint16(bpfLD|bpfW|bpfABS), filter[2].Code, "third instruction should load syscall nr")
	assert.Equal(t, uint32(0), filter[2].K, "third instruction offset should be 0")

	// Second-to-last: ALLOW
	allowIdx := len(filter) - 2
	assert.Equal(t, uint16(bpfRET|bpfK), filter[allowIdx].Code, "second-to-last should be RET")
	assert.Equal(t, uint32(seccompRetAllow), filter[allowIdx].K, "second-to-last should be ALLOW")

	// Last: ERRNO(EPERM)
	lastIdx := len(filter) - 1
	assert.Equal(t, uint16(bpfRET|bpfK), filter[lastIdx].Code, "last should be RET")
	assert.Equal(t, uint32(seccompRetErrno|errnoEPERM), filter[lastIdx].K, "last should be ERRNO(EPERM)")
}

func TestBlockedSyscalls(t *testing.T) {
	blocked, auditArch := blockedSyscalls()

	require.Len(t, blocked, 5)

	switch runtime.GOARCH {
	case "amd64":
		assert.Equal(t, uint32(auditArchX86_64), auditArch)
		expected := []uint32{
			sysProcessVMReadvAmd64,
			sysProcessVMWritevAmd64,
			sysPtraceAmd64,
			sysKexecLoadAmd64,
			sysKexecFileLoadAmd64,
		}
		for i, nr := range expected {
			assert.Equal(t, nr, blocked[i], "blocked[%d]", i)
		}
	case "arm64":
		assert.Equal(t, uint32(auditArchAARCH64), auditArch)
	}
}

func TestWipeBytes(t *testing.T) {
	data := []byte("secret-api-key-value")
	wipeBytes(data)
	for i, b := range data {
		assert.Equal(t, byte(0), b, "byte %d not wiped", i)
	}
}

func TestWipeMap(t *testing.T) {
	m := map[string]string{
		"ANTHROPIC_API_KEY": "sk-ant-api03-xxx",
		"OTHER_KEY":         "other-value",
	}
	wipeMap(m)
	assert.Empty(t, m)
}

func TestIsSandboxLauncher(t *testing.T) {
	assert.False(t, isSandboxLauncher(), "should not be sandbox launcher by default")

	t.Setenv(sandboxLauncherEnvKey, "1")
	assert.True(t, isSandboxLauncher(), "should be sandbox launcher when env var is set")
}

func TestSandboxModeFromCmdline(t *testing.T) {
	tests := []struct {
		name    string
		cmdline string
		want    sandboxMode
	}{
		{"empty", "", sandboxModeDefault},
		{"plain boot", "console=hvc0 root=/dev/vda rw init=/init", sandboxModeDefault},
		{"allow sudo", "console=hvc0 matchlock.allow_sudo=1 matchlock.cpus=1", sandboxModeAllowSudo},
		{"privileged", "console=hvc0 matchlock.privileged=1", sandboxModePrivileged},
		{"privileged wins after", "matchlock.allow_sudo=1 matchlock.privileged=1", sandboxModePrivileged},
		{"privileged wins before", "matchlock.privileged=1 matchlock.allow_sudo=1", sandboxModePrivileged},
		{"other value ignored", "matchlock.allow_sudo=0 matchlock.privileged=0", sandboxModeDefault},
		{"prefix only ignored", "matchlock.allow_sudo=1x", sandboxModeDefault},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, sandboxModeFromCmdline(tt.cmdline))
		})
	}
}

func TestLauncherStepsPerMode(t *testing.T) {
	defaultCaps := []uintptr{capSysPtrace, capSysAdmin, capSysModule, capSysRawio, capSysBoot}

	assert.Equal(t, defaultCaps, droppedCapabilities(sandboxModeDefault))
	assert.True(t, setsNoNewPrivs(sandboxModeDefault))
	assert.True(t, installsSeccomp(sandboxModeDefault))

	// allow-sudo: same bounding set, no no_new_privs, seccomp stays on.
	assert.Equal(t, defaultCaps, droppedCapabilities(sandboxModeAllowSudo))
	assert.False(t, setsNoNewPrivs(sandboxModeAllowSudo))
	assert.True(t, installsSeccomp(sandboxModeAllowSudo))

	assert.Empty(t, droppedCapabilities(sandboxModePrivileged))
	assert.False(t, setsNoNewPrivs(sandboxModePrivileged))
	assert.False(t, installsSeccomp(sandboxModePrivileged))
}

func TestAllowSudoCapabilitiesKeepPackageManagement(t *testing.T) {
	// Capabilities apt, dpkg, pecl and sudo rely on must never be dropped.
	const (
		capChown          = 0
		capDacOverride    = 1
		capDacReadSearch  = 2
		capFowner         = 3
		capFsetid         = 4
		capKill           = 5
		capSetgid         = 6
		capSetuid         = 7
		capSetpcap        = 8
		capNetBindService = 10
		capSysChroot      = 18
		capSysResource    = 24
		capMknod          = 27
		capAuditWrite     = 29
		capSetfcap        = 31
	)
	dropped := droppedCapabilities(sandboxModeAllowSudo)
	for _, needed := range []uintptr{capChown, capDacOverride, capDacReadSearch, capFowner, capFsetid, capKill, capSetgid, capSetuid, capSetpcap, capNetBindService, capSysChroot, capSysResource, capMknod, capAuditWrite, capSetfcap} {
		assert.NotContains(t, dropped, needed, "capability %d must stay in the bounding set", needed)
	}
}

func TestAllowSudoSeccompIsSupersetOfDefault(t *testing.T) {
	defaultBlocked, defaultArch := blockedSyscallsFor(sandboxModeDefault)
	sudoBlocked, sudoArch := blockedSyscallsFor(sandboxModeAllowSudo)

	assert.Equal(t, defaultArch, sudoArch)
	for _, nr := range defaultBlocked {
		assert.Contains(t, sudoBlocked, nr)
	}
	require.Len(t, sudoBlocked, len(defaultBlocked)+5)

	var extra []uint32
	switch runtime.GOARCH {
	case "arm64":
		extra = []uint32{sysBpfArm64, sysPerfEventOpenArm64, sysInitModuleArm64, sysFinitModuleArm64, sysDeleteModuleArm64}
	default:
		extra = []uint32{sysBpfAmd64, sysPerfEventOpenAmd64, sysInitModuleAmd64, sysFinitModuleAmd64, sysDeleteModuleAmd64}
	}
	for _, nr := range extra {
		assert.Contains(t, sudoBlocked, nr)
		assert.NotContains(t, defaultBlocked, nr, "default filter must stay unchanged")
	}
}

// evalSeccomp runs the BPF program against a syscall number, enough of the
// classic BPF machine for the instructions buildSeccompFilterFor emits.
func evalSeccomp(t *testing.T, filter []sockFilter, arch, nr uint32) uint32 {
	t.Helper()
	var acc uint32
	for pc := 0; pc < len(filter); pc++ {
		ins := filter[pc]
		switch ins.Code {
		case bpfLD | bpfW | bpfABS:
			switch ins.K {
			case 0:
				acc = nr
			case 4:
				acc = arch
			default:
				t.Fatalf("unexpected load offset %d", ins.K)
			}
		case bpfJMP | bpfJEQ | bpfK:
			if acc == ins.K {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case bpfRET | bpfK:
			return ins.K
		default:
			t.Fatalf("unexpected instruction 0x%x", ins.Code)
		}
	}
	t.Fatal("filter fell off the end")
	return 0
}

func TestSeccompFilterVerdicts(t *testing.T) {
	_, arch := blockedSyscallsFor(sandboxModeDefault)
	defaultFilter := buildSeccompFilterFor(sandboxModeDefault)
	sudoFilter := buildSeccompFilterFor(sandboxModeAllowSudo)
	deny := uint32(seccompRetErrno | errnoEPERM)

	sudoBlocked, _ := blockedSyscallsFor(sandboxModeAllowSudo)
	defaultBlocked, _ := blockedSyscallsFor(sandboxModeDefault)
	for _, nr := range sudoBlocked {
		assert.Equal(t, deny, evalSeccomp(t, sudoFilter, arch, nr), "allow-sudo must deny syscall %d", nr)
	}
	for _, nr := range defaultBlocked {
		assert.Equal(t, deny, evalSeccomp(t, defaultFilter, arch, nr), "default must deny syscall %d", nr)
	}

	// Syscalls package management uses stay allowed: setuid/setresuid,
	// setgroups, fchownat and execve.
	var allowed []uint32
	switch runtime.GOARCH {
	case "arm64":
		allowed = []uint32{146 /* setuid */, 147 /* setresuid */, 159 /* setgroups */, 54 /* fchownat */, 221 /* execve */}
	default:
		allowed = []uint32{105 /* setuid */, 117 /* setresuid */, 116 /* setgroups */, 260 /* fchownat */, 59 /* execve */}
	}
	for _, nr := range allowed {
		assert.Equal(t, uint32(seccompRetAllow), evalSeccomp(t, sudoFilter, arch, nr), "allow-sudo must allow syscall %d", nr)
	}
}

func TestProtectsProcSysOnlyInAllowSudo(t *testing.T) {
	assert.False(t, protectsProcSys(sandboxModeDefault))
	assert.True(t, protectsProcSys(sandboxModeAllowSudo))
	assert.False(t, protectsProcSys(sandboxModePrivileged))
}

type mountCall struct {
	source, target, fstype string
	flags                  uintptr
}

func TestBindReadOnly(t *testing.T) {
	var calls []mountCall
	rec := func(source, target, fstype string, flags uintptr, _ string) error {
		calls = append(calls, mountCall{source, target, fstype, flags})
		return nil
	}
	require.NoError(t, bindReadOnly("/proc/sys", rec))
	require.Len(t, calls, 2)

	assert.Equal(t, mountCall{"/proc/sys", "/proc/sys", "", syscall.MS_BIND | syscall.MS_REC}, calls[0])
	assert.Equal(t, "/proc/sys", calls[1].target)
	for _, flag := range []uintptr{syscall.MS_BIND, syscall.MS_REMOUNT, syscall.MS_RDONLY} {
		assert.NotZero(t, calls[1].flags&flag, "remount must carry flag 0x%x", flag)
	}
}

func TestBindReadOnlyFailsClosed(t *testing.T) {
	failing := func(_, _, _ string, flags uintptr, _ string) error {
		if flags&syscall.MS_REMOUNT != 0 {
			return syscall.EPERM
		}
		return nil
	}
	err := bindReadOnly("/proc/sys", failing)
	require.ErrorIs(t, err, ErrProtectProcSys)
	require.ErrorIs(t, err, syscall.EPERM)
}

func TestBindReadOnlyRealMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root with CAP_SYS_ADMIN")
	}
	dir := t.TempDir()
	if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, ""); err != nil {
		t.Skipf("mount not permitted here: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) })
	require.NoError(t, os.WriteFile(dir+"/knob", []byte("0"), 0o644))

	require.NoError(t, bindReadOnly(dir, syscall.Mount))
	t.Cleanup(func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) })

	err := os.WriteFile(dir+"/knob", []byte("1"), 0o644)
	require.ErrorIs(t, err, syscall.EROFS)
}
