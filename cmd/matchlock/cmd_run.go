package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/term"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/audit"
	"github.com/jingkaihe/matchlock/pkg/image"
	"github.com/jingkaihe/matchlock/pkg/sandbox"
	"github.com/jingkaihe/matchlock/pkg/state"
	"github.com/jingkaihe/matchlock/pkg/vm"
)

const (
	detachedVMPollInterval = 100 * time.Millisecond
)

var runCmd = &cobra.Command{
	Use:   "run [flags] -- <command>",
	Short: "Run a command in a new sandbox",
	Long: `Run a command in a new sandbox.

Environment Variables (-e/--env, --env-file):
  Non-secret environment variables are visible inside the VM and in VM state
  output (for example 'matchlock get' and 'matchlock inspect').

  Formats:
    --env KEY=VALUE            Set inline value
    --env KEY                  Read from host environment ($KEY)
    --env-file /path/to/.env   Read KEY=VALUE or KEY entries per line

Secrets (--secret):
  Secrets are injected via MITM proxy - the real value never enters the VM.
  The VM sees a placeholder, which is replaced with the real value in HTTP headers.

	Formats:
	    NAME=VALUE@host1,host2     Inline secret value for specified hosts
	    NAME@host1,host2           Read secret from $NAME environment variable

	Custom placeholders:
	    --secret-placeholder NAME=value   Override the in-VM placeholder value
	    --secret-file /path/to/secrets.json  Load full secret definitions from JSON
	    --secret-from-file NAME=/path@hosts  Read the value per request (rotating credentials)

Upstream proxy (the guest notices nothing):
	    --upstream-proxy http://proxy:80@host1,*.host2   Tunnel the proxy's own connections for these hosts via CONNECT
	    --upstream-proxy-auth-file proxy:80=/path         user:password for it, read on the host only

Request audit:
	    --audit-db /path/to/audit.db   Record every outbound request into SQLite
	    --record /path/to/requests.jsonl  Full exchanges (headers, bodies) for filtering and replay

	Note: When using sudo, env vars are not preserved. Use 'sudo -E' or pass inline.

Volume Mounts (-v):
  Requires --workspace. Guest paths are relative to workspace (or use full workspace paths):
  ./mycode:code                    Isolated snapshot mount to <workspace>/code (default)
  ./mycode:code:overlay            Same as above (explicit)
  ./data:/workspace/data           Same as above (explicit guest path)
  /host/path:subdir:host_fs        Read-write host mount to <workspace>/subdir
  /host/path:subdir:ro             Read-only host mount to <workspace>/subdir
  /host/path:subdir:host_fs,uid=1000,gid=1000
                                    Host mount whose files appear owned by 1000:1000

Raw Disk Mounts (--disk):
  Attach an ext4 disk image directly as a block device.
  Use @<name> to mount a named volume:
  /host/cache.ext4:/var/lib/buildkit
  @buildkit-cache:/var/lib/buildkit
  /host/data.ext4:/mnt/data:ro
  @pgdata:/var/lib/postgresql:uid=999,gid=999
  Ownership options chown the mount root only and require a writable disk.

Wildcard Patterns for --allow-host:
  *                      Allow all hosts
  *.example.com          Allow all subdomains (api.example.com, a.b.example.com)
  api-*.example.com      Allow pattern match (api-v1.example.com, api-prod.example.com)

Custom hosts with --add-host:
  --add-host api.internal:10.0.0.10
  --add-host db.internal:10.0.0.11`,
	Example: `  matchlock run --image alpine:latest -it sh
	  matchlock run --image python:3.12-alpine python3 -c 'print(42)'
	  matchlock run --image alpine:latest --rm=false   # keep VM alive after exit
	  matchlock run --image nginx:latest -d            # detached (same lifecycle as --rm=false)
	  matchlock exec <vm-id> echo hello                # exec into running VM

  # With non-secret env vars
  matchlock run --image alpine:latest -e FOO=bar -- sh -c 'echo $FOO'
  matchlock run --image alpine:latest --env-file .env -- printenv

  # With secrets (MITM replaces placeholder in HTTP requests)
  export ANTHROPIC_API_KEY=sk-xxx
  matchlock run --image python:3.12-alpine \
    --secret ANTHROPIC_API_KEY@api.anthropic.com \
    python call_api.py`,
	Args: cobra.ArbitraryArgs,
	RunE: runRun,
}

func init() {
	runCmd.Flags().String("image", "", "Container image (required)")
	runCmd.Flags().String("workspace", "", "Guest mount point for VFS (required with --volume)")
	runCmd.Flags().String("kernel", "", "Guest kernel ref: file:///absolute/path or OCI image reference")
	runCmd.Flags().StringSlice("allow-host", nil, "Allowed hosts (can be repeated)")
	runCmd.Flags().StringSlice("add-host", nil, "Add a custom host-to-IP mapping (host:ip, can be repeated)")
	runCmd.Flags().StringArrayP("volume", "v", nil, fmt.Sprintf("Volume mount, repeatable (host:guest = overlay snapshot by default; use :%s for direct rw host mount, :%s for read-only host mount; host_fs supports uid/gid owner options; symlinks leading out of a mount are refused)", api.MountTypeHostFS, api.MountOptionReadonlyShort))
	runCmd.Flags().StringArray("disk", nil, "Attach raw ext4 disk image (host_path:guest_mount[:option[,option...]] or @volume_name:guest_mount[:option[,option...]])")
	runCmd.Flags().StringArrayP("env", "e", nil, "Environment variable (KEY=VALUE or KEY; can be repeated)")
	runCmd.Flags().StringArray("env-file", nil, "Environment file (KEY=VALUE or KEY per line; can be repeated)")
	runCmd.Flags().StringArray("secret", nil, "Secret (NAME=VALUE@host1,host2 or NAME@host1,host2)")
	runCmd.Flags().StringArray("secret-placeholder", nil, "Secret placeholder override (NAME=PLACEHOLDER; can be repeated)")
	runCmd.Flags().String("secret-file", "", "JSON file with full secret definitions (name -> {value, placeholder, hosts})")
	runCmd.Flags().StringSlice("dns-servers", nil, "DNS servers (default: 8.8.8.8,8.8.4.4)")
	runCmd.Flags().String("hostname", "", "Guest hostname (default: sandbox ID)")
	runCmd.Flags().Int("mtu", api.DefaultNetworkMTU, "Network MTU for guest interface")
	runCmd.Flags().Bool("no-network", false, "Create sandbox with no network interfaces")
	runCmd.Flags().Bool("network-intercept", false, "Force network interception proxy/stack even when allow-list and secrets are empty")
	runCmd.Flags().Bool("allow-private-ips", false, "Allow connections to private IP ranges (10/8, 172.16/12, 192.168/16)")
	runCmd.Flags().Bool("guard-resolved-ips", false, "Resolve allowed hostnames in the proxy and refuse loopback, link-local, metadata and this host's own addresses unless allowed as a literal")
	runCmd.Flags().Bool("dns-allowlist", false, "Answer guest DNS queries only for names matching --allow-host and refuse the rest")
	runCmd.Flags().StringArray("deny-request", nil, "Refuse a request on an allowed host before any secret is put in: \"METHOD HOST PATH-REGEX\" (METHOD * for any, !GET,HEAD for all but those; can be repeated)")
	addAllowRequestFlag(runCmd.Flags())
	runCmd.Flags().String("mask-registry", "", "Registry of secrets found at runtime (patch 12): placeholders in it are restored towards their source host")
	runCmd.Flags().String("mask-service", "", "Unix socket of the masker that scans responses from --mask-host (patch 12)")
	runCmd.Flags().StringArray("mask-host", nil, "Host whose responses are scanned by --mask-service and masked (repeatable)")
	runCmd.Flags().StringArray("mask-api-host", nil, "Model endpoint whose /v1/messages requests are masked by --mask-service; placeholders the guest sent are restored in the answer (repeatable)")
	addUpstreamProxyFlags(runCmd.Flags())
	runCmd.Flags().StringArray("secret-from-file", nil, "Secret whose value is read from a file at request time (NAME=/path/to/file@host1,host2)")
	runCmd.Flags().StringArray("secret-body-target", nil, "Allow a secret's placeholder to be replaced in the request body for a target: \"NAME=METHOD PATH-REGEX\" (e.g. \"PW=POST /auth/\"; form/json only; can be repeated)")
	runCmd.Flags().String("audit-db", "", "Record every outbound request into this SQLite file (method, host, url, status, bytes, duration, blocked)")
	runCmd.Flags().String("record", "", "Record full request/response exchanges as JSONL (headers and bodies, credentials stay placeholders)")
	runCmd.Flags().StringArrayP("publish", "p", nil, "Publish a host port to a sandbox port ([LOCAL_PORT:]REMOTE_PORT)")
	runCmd.Flags().StringSlice("address", []string{"127.0.0.1"}, "Address to bind published ports on the host (can be repeated)")
	runCmd.Flags().Float64("cpus", float64(api.DefaultCPUs), "Number of CPUs (supports fractional values, e.g. 0.5)")
	runCmd.Flags().Int("memory", api.DefaultMemoryMB, "Memory in MB")
	runCmd.Flags().Int("timeout", api.DefaultTimeoutSeconds, "Timeout in seconds")
	runCmd.Flags().Int("disk-size", api.DefaultDiskSizeMB, "Disk size in MB")
	runCmd.Flags().BoolP("detach", "d", false, "Run sandbox in detached mode (implies --rm=false; incompatible with -t/-i)")
	runCmd.Flags().BoolP("tty", "t", false, "Allocate a pseudo-TTY")
	runCmd.Flags().BoolP("interactive", "i", false, "Keep STDIN open")
	runCmd.Flags().Bool("pull", false, "Always pull image from registry (ignore cache)")
	runCmd.Flags().Bool("rm", true, "Remove sandbox after command exits (set --rm=false to keep running)")
	runCmd.Flags().Bool("privileged", false, "Skip in-guest security restrictions (seccomp, cap drop, no_new_privs)")
	runCmd.Flags().String("rootfs-upper", "", "Persistent overlay upper image (host path; created on first use, reused and never deleted; one VM at a time)")
	runCmd.Flags().StringArray("rootfs-protect", nil, "Guest path reset to the image on every start of a persistent --rootfs-upper (repeatable; '*' at the end of the last element, e.g. /usr/local/bin/sandburg-*)")
	runCmd.Flags().Bool("allow-sudo", false, "Let setuid binaries such as sudo work in the guest (skips only no_new_privs; seccomp and cap drop stay)")
	runCmd.Flags().StringP("workdir", "w", "", "Working directory inside the sandbox (default: image WORKDIR, then configured workspace path)")
	runCmd.Flags().StringP("user", "u", "", "Run as user (uid, uid:gid, or username; overrides image USER)")
	runCmd.Flags().String("entrypoint", "", "Override image ENTRYPOINT")
	runCmd.Flags().Duration("graceful-shutdown", api.DefaultGracefulShutdownPeriod, "Graceful shutdown timeout before force-stopping the VM ")
	runCmd.MarkFlagRequired("image")

	viper.BindPFlag("run.image", runCmd.Flags().Lookup("image"))
	viper.BindPFlag("run.workspace", runCmd.Flags().Lookup("workspace"))
	viper.BindPFlag("run.kernel", runCmd.Flags().Lookup("kernel"))
	viper.BindPFlag("run.allow-host", runCmd.Flags().Lookup("allow-host"))
	viper.BindPFlag("run.add-host", runCmd.Flags().Lookup("add-host"))
	viper.BindPFlag("run.volume", runCmd.Flags().Lookup("volume"))
	viper.BindPFlag("run.disk", runCmd.Flags().Lookup("disk"))
	viper.BindPFlag("run.env", runCmd.Flags().Lookup("env"))
	viper.BindPFlag("run.env-file", runCmd.Flags().Lookup("env-file"))
	viper.BindPFlag("run.secret", runCmd.Flags().Lookup("secret"))
	viper.BindPFlag("run.secret-placeholder", runCmd.Flags().Lookup("secret-placeholder"))
	viper.BindPFlag("run.secret-file", runCmd.Flags().Lookup("secret-file"))
	viper.BindPFlag("run.hostname", runCmd.Flags().Lookup("hostname"))
	viper.BindPFlag("run.mtu", runCmd.Flags().Lookup("mtu"))
	viper.BindPFlag("run.no-network", runCmd.Flags().Lookup("no-network"))
	viper.BindPFlag("run.network-intercept", runCmd.Flags().Lookup("network-intercept"))
	viper.BindPFlag("run.publish", runCmd.Flags().Lookup("publish"))
	viper.BindPFlag("run.address", runCmd.Flags().Lookup("address"))
	viper.BindPFlag("run.cpus", runCmd.Flags().Lookup("cpus"))
	viper.BindPFlag("run.memory", runCmd.Flags().Lookup("memory"))
	viper.BindPFlag("run.timeout", runCmd.Flags().Lookup("timeout"))
	viper.BindPFlag("run.disk-size", runCmd.Flags().Lookup("disk-size"))
	viper.BindPFlag("run.detach", runCmd.Flags().Lookup("detach"))
	viper.BindPFlag("run.tty", runCmd.Flags().Lookup("tty"))
	viper.BindPFlag("run.interactive", runCmd.Flags().Lookup("interactive"))
	viper.BindPFlag("run.pull", runCmd.Flags().Lookup("pull"))
	viper.BindPFlag("run.rm", runCmd.Flags().Lookup("rm"))

	rootCmd.AddCommand(runCmd)
}

func runRun(cmd *cobra.Command, args []string) error {
	// Image & lifecycle
	imageName, _ := cmd.Flags().GetString("image")
	pull, _ := cmd.Flags().GetBool("pull")
	rm, _ := cmd.Flags().GetBool("rm")
	privileged, _ := cmd.Flags().GetBool("privileged")
	allowSudo, _ := cmd.Flags().GetBool("allow-sudo")
	rootfsUpper, _ := cmd.Flags().GetString("rootfs-upper")
	rootfsProtect, _ := cmd.Flags().GetStringArray("rootfs-protect")

	// Resources
	cpus, _ := cmd.Flags().GetFloat64("cpus")
	memory, _ := cmd.Flags().GetInt("memory")
	diskSize, _ := cmd.Flags().GetInt("disk-size")
	timeout, _ := cmd.Flags().GetInt("timeout")

	// Exec options
	detach, _ := cmd.Flags().GetBool("detach")
	tty, _ := cmd.Flags().GetBool("tty")
	interactive, _ := cmd.Flags().GetBool("interactive")
	interactiveMode := tty && interactive
	if err := validateDetachFlags(detach, tty, interactive); err != nil {
		return err
	}
	if detach {
		rm = false
	}
	if detach {
		return startDetachedRun()
	}
	workspace, _ := cmd.Flags().GetString("workspace")
	workspaceSet := cmd.Flags().Changed("workspace")
	kernelRef, _ := cmd.Flags().GetString("kernel")
	workdir, _ := cmd.Flags().GetString("workdir")

	// Network & security
	allowHosts, _ := cmd.Flags().GetStringSlice("allow-host")
	addHostSpecs, _ := cmd.Flags().GetStringSlice("add-host")
	volumes, _ := cmd.Flags().GetStringArray("volume")
	diskMountSpecs, _ := cmd.Flags().GetStringArray("disk")
	envVars, _ := cmd.Flags().GetStringArray("env")
	envFiles, _ := cmd.Flags().GetStringArray("env-file")
	secrets, _ := cmd.Flags().GetStringArray("secret")
	secretPlaceholders, _ := cmd.Flags().GetStringArray("secret-placeholder")
	secretFile, _ := cmd.Flags().GetString("secret-file")
	dnsServers, _ := cmd.Flags().GetStringSlice("dns-servers")
	hostname, _ := cmd.Flags().GetString("hostname")
	networkMTU, _ := cmd.Flags().GetInt("mtu")
	noNetwork, _ := cmd.Flags().GetBool("no-network")
	networkIntercept, _ := cmd.Flags().GetBool("network-intercept")
	allowPrivateIPs, _ := cmd.Flags().GetBool("allow-private-ips")
	guardResolvedIPs, _ := cmd.Flags().GetBool("guard-resolved-ips")
	dnsAllowlist, _ := cmd.Flags().GetBool("dns-allowlist")
	denyRequests, _ := cmd.Flags().GetStringArray("deny-request")
	allowRequests, err := allowRequestsFromFlags(cmd.Flags())
	if err != nil {
		return err
	}
	dynamicMasking := dynamicMaskingFromFlags(cmd.Flags())
	upstreamProxies, err := upstreamProxiesFromFlags(cmd.Flags())
	if err != nil {
		return err
	}
	secretFromFiles, _ := cmd.Flags().GetStringArray("secret-from-file")
	secretBodyTargets, _ := cmd.Flags().GetStringArray("secret-body-target")
	auditDB, _ := cmd.Flags().GetString("audit-db")
	recordPath, _ := cmd.Flags().GetString("record")
	publishSpecs, _ := cmd.Flags().GetStringArray("publish")
	addresses, _ := cmd.Flags().GetStringSlice("address")

	if networkMTU <= 0 {
		return fmt.Errorf("--mtu must be > 0")
	}
	vcpuCount, ok := api.VCPUCount(cpus)
	if !ok {
		return fmt.Errorf("--cpus must be a finite number > 0")
	}
	hostCPUs := runtime.NumCPU()
	if vcpuCount > hostCPUs {
		return fmt.Errorf("--cpus must be <= host cpus (%d)", hostCPUs)
	}
	if noNetwork {
		if len(allowHosts) > 0 {
			return fmt.Errorf("--no-network cannot be combined with --allow-host")
		}
		if len(secrets) > 0 || secretFile != "" || len(secretPlaceholders) > 0 {
			return fmt.Errorf("--no-network cannot be combined with --secret")
		}
		if networkIntercept {
			return fmt.Errorf("--no-network cannot be combined with --network-intercept")
		}
	}

	// Shutdown
	gracefulShutdown, _ := cmd.Flags().GetDuration("graceful-shutdown")

	user, _ := cmd.Flags().GetString("user")
	entrypoint, _ := cmd.Flags().GetString("entrypoint")

	resolvedCommand := append([]string(nil), args...)

	var ctx context.Context
	var cancel context.CancelFunc

	if cmd.Flags().Changed("timeout") {
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()
	ctx, cancel = contextWithSignal(ctx)
	defer cancel()

	builder := image.NewBuilder(&image.BuildOptions{
		ForcePull: pull,
	})

	buildResult, err := builder.Build(ctx, imageName)
	if err != nil {
		return errx.Wrap(ErrBuildingRootfs, err)
	}
	if !buildResult.Cached {
		fmt.Fprintf(os.Stderr, "Built rootfs from %s (%.1f MB)\n", imageName, float64(buildResult.Size)/(1024*1024))
	}

	var imageCfg *api.ImageConfig
	if buildResult.OCI != nil {
		imageCfg = &api.ImageConfig{
			User:       buildResult.OCI.User,
			WorkingDir: buildResult.OCI.WorkingDir,
			Entrypoint: buildResult.OCI.Entrypoint,
			Cmd:        buildResult.OCI.Cmd,
			Env:        buildResult.OCI.Env,
		}
	}

	// CLI --user overrides image USER
	if user != "" {
		if imageCfg == nil {
			imageCfg = &api.ImageConfig{}
		}
		imageCfg.User = user
	}

	// CLI --entrypoint overrides image ENTRYPOINT (single string, like Docker)
	if cmd.Flags().Changed("entrypoint") {
		if imageCfg == nil {
			imageCfg = &api.ImageConfig{}
		}
		if entrypoint == "" {
			imageCfg.Entrypoint = nil
		} else {
			imageCfg.Entrypoint = []string{entrypoint}
		}
	}

	// Compose command from image ENTRYPOINT/CMD and user args.
	// Always route through ComposeCommand so --entrypoint is applied even when
	// user provides args (args replace CMD but ENTRYPOINT is always prepended).
	if imageCfg != nil {
		composed := imageCfg.ComposeCommand(args)
		if len(composed) > 0 {
			resolvedCommand = composed
		}
	}
	command := api.ShellQuoteArgs(resolvedCommand)

	if rm && command == "" && !interactiveMode {
		return fmt.Errorf("command required (or use --rm=false to start without a command)")
	}

	sandboxOpts := &sandbox.Options{
		RootfsPaths:   buildResult.LowerPaths,
		RootfsFSTypes: buildResult.LowerFSTypes,
	}

	var vfsConfig *api.VFSConfig
	if workspaceSet || len(volumes) > 0 {
		vfsConfig = &api.VFSConfig{Workspace: workspace}
	}
	if len(volumes) > 0 {
		if workspace == "" {
			return fmt.Errorf("--workspace is required when using --volume")
		}
		mounts := make(map[string]api.MountConfig)
		for _, vol := range volumes {
			spec, err := api.ParseVolumeMountSpec(vol, workspace)
			if err != nil {
				return errx.With(ErrInvalidVolume, " %q: %w", vol, err)
			}

			mount := api.MountConfig{
				Type:     spec.Type,
				HostPath: spec.HostPath,
				Readonly: spec.Readonly,
				OwnerUID: spec.OwnerUID,
				OwnerGID: spec.OwnerGID,
			}
			mounts[spec.GuestPath] = mount
		}
		vfsConfig.Mounts = mounts
	}

	hasVFSMounts := vfsConfig != nil && len(vfsConfig.Mounts) > 0
	extraDisks := make([]api.DiskMount, 0, len(diskMountSpecs))
	for _, spec := range diskMountSpecs {
		diskMount, err := parseDiskMountSpec(spec)
		if err != nil {
			return errx.With(ErrInvalidDiskMount, " %q: %w", spec, err)
		}
		if hasVFSMounts && diskMountShadowedByWorkspace(diskMount.GuestMount, vfsConfig.Workspace) {
			return errx.With(ErrInvalidDiskMount, " %q: guest mount %q is inside workspace %q and will be shadowed by the VFS mount", spec, diskMount.GuestMount, vfsConfig.Workspace)
		}
		extraDisks = append(extraDisks, diskMount)
	}

	parsedSecrets, err := parseRunSecrets(secrets, secretPlaceholders, secretFile, secretFromFiles, secretBodyTargets)
	if err != nil {
		return err
	}

	parsedEnv, err := api.ParseEnvs(envVars, envFiles)
	if err != nil {
		return errx.Wrap(ErrInvalidEnv, err)
	}

	addHosts, err := api.ParseAddHosts(addHostSpecs)
	if err != nil {
		return errx.Wrap(ErrInvalidAddHost, err)
	}

	portForwards, err := api.ParsePortForwards(publishSpecs)
	if err != nil {
		return errx.Wrap(ErrInvalidPortForward, err)
	}
	if len(portForwards) > 0 {
		addresses, err = normalizePortForwardAddresses(addresses)
		if err != nil {
			return errx.Wrap(ErrInvalidPortForwardAddr, err)
		}
	}

	config := &api.Config{
		Image:         imageName,
		Privileged:    privileged,
		AllowSudo:     allowSudo,
		RootfsUpper:   rootfsUpper,
		RootfsProtect: rootfsProtect,
		Kernel:        &api.KernelConfig{Ref: kernelRef},
		Resources: &api.Resources{
			CPUs:           cpus,
			MemoryMB:       memory,
			DiskSizeMB:     diskSize,
			TimeoutSeconds: timeout,
		},
		Network: &api.NetworkConfig{
			AllowedHosts:     allowHosts,
			AddHosts:         addHosts,
			BlockPrivateIPs:  !allowPrivateIPs,
			GuardResolvedIPs: guardResolvedIPs,
			DNSAllowlist:     dnsAllowlist,
			DenyRequests:     denyRequests,
			AllowRequests:    allowRequests,
			DynamicMasking:   dynamicMasking,
			UpstreamProxies:  upstreamProxies,
			RecordPath:       recordPath,
			NoNetwork:        noNetwork,
			Intercept:        networkIntercept,
			Secrets:          parsedSecrets,
			DNSServers:       dnsServers,
			Hostname:         hostname,
			MTU:              networkMTU,
		},
		VFS:        vfsConfig,
		Env:        parsedEnv,
		ExtraDisks: extraDisks,
		ImageCfg:   imageCfg,
	}
	if err := config.Network.Validate(); err != nil {
		return err
	}
	if err := config.ValidateVFS(); err != nil {
		return err
	}

	sb, err := sandbox.New(ctx, config, sandboxOpts)
	if err != nil {
		return errx.Wrap(ErrCreateSandbox, err)
	}

	if err := sb.Start(ctx); err != nil {
		closeErr := sb.Close(ctx)
		if closeErr != nil {
			return errors.Join(errx.Wrap(ErrStartSandbox, err), errx.Wrap(ErrCloseSandbox, closeErr))
		}
		return errx.Wrap(ErrStartSandbox, err)
	}

	// Ausgehende Requests mitschreiben. Der Proxy sieht sie ohnehin; ohne
	// Mitschrift ist diese Sicht nach dem Ende der VM verloren.
	if auditDB != "" {
		auditLog, auditErr := audit.Open(auditDB, sb.ID(), imageName, workspace, strings.Join(resolvedCommand, " "))
		if auditErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: audit log disabled: %v\n", auditErr)
		} else {
			defer auditLog.Close()
			go auditLog.Consume(ctx, sb.Events())
		}
	}

	// Start exec relay server so `matchlock exec` can connect from another process
	execRelay := sandbox.NewExecRelay(sb)
	stateMgr := state.NewManager()
	execSocketPath := stateMgr.ExecSocketPath(sb.ID())
	if err := execRelay.Start(execSocketPath); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to start exec relay: %v\n", err)
	}
	defer execRelay.Stop()

	if !rm {
		fmt.Fprintf(os.Stderr, "Sandbox %s is running\n", sb.ID())
		fmt.Fprintf(os.Stderr, "  Connect: matchlock exec %s -it bash\n", sb.ID())
		fmt.Fprintf(os.Stderr, "  Stop:    matchlock kill %s\n", sb.ID())
	}

	cleanupSandbox := func(remove bool) error {
		c, cancel := closeContext(gracefulShutdown)
		defer cancel()

		var errs []error
		if err := sb.Close(c); err != nil {
			errs = append(errs, errx.Wrap(ErrCloseSandbox, err))
		}
		if remove {
			if err := stateMgr.Remove(sb.ID()); err != nil {
				errs = append(errs, errx.Wrap(ErrRemoveSandbox, err))
			}
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
		return nil
	}

	var pfManager *sandbox.PortForwardManager
	if len(portForwards) > 0 {
		pfManager, err = sb.StartPortForwards(ctx, addresses, portForwards)
		if err != nil {
			pfErr := errx.Wrap(ErrPortForwardListen, err)
			if rm {
				if cleanupErr := cleanupSandbox(true); cleanupErr != nil {
					return errors.Join(pfErr, cleanupErr)
				}
			}
			return pfErr
		}
		defer pfManager.Close()
		for _, b := range pfManager.Bindings() {
			fmt.Fprintf(os.Stderr, "Forwarding %s:%d -> sandbox:%d\n", b.Address, b.LocalPort, b.RemotePort)
		}
	}

	if interactiveMode {
		exitCode := runInteractive(ctx, sb, command, workdir)
		if rm {
			if err := cleanupSandbox(true); err != nil {
				return err
			}
			return commandExit(exitCode)
		}
		// Keep sandbox alive for follow-up `matchlock exec` sessions.
		<-ctx.Done()
		return cleanupSandbox(false)
	}

	if command != "" {
		logWriter, err := openVMLogAppender(stateMgr.LogPath(sb.ID()))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to open VM log: %v\n", err)
		}
		if logWriter != nil {
			defer logWriter.Close()
		}

		stdout := io.Writer(os.Stdout)
		stderr := io.Writer(os.Stderr)
		if logWriter != nil {
			stdout = io.MultiWriter(os.Stdout, logWriter)
			stderr = io.MultiWriter(os.Stderr, logWriter)
		}

		opts := &api.ExecOptions{
			Stdout: stdout,
			Stderr: stderr,
		}
		if interactive {
			opts.Stdin = os.Stdin
		}
		if workdir != "" {
			opts.WorkingDir = workdir
		}
		result, err := sb.Exec(ctx, command, opts)
		if err != nil {
			if rm {
				if cleanupErr := cleanupSandbox(true); cleanupErr != nil {
					return errors.Join(errx.Wrap(ErrExecCommand, err), cleanupErr)
				}
			}
			return errx.Wrap(ErrExecCommand, err)
		}

		if rm {
			if err := cleanupSandbox(true); err != nil {
				return err
			}
			return commandExit(result.ExitCode)
		}
	}

	if !rm {
		// Block until signal — keeps the sandbox alive for `matchlock exec`
		<-ctx.Done()
		return cleanupSandbox(false)
	}

	return nil
}

func parseRunSecrets(secretSpecs, placeholderSpecs []string, secretFile string, secretFromFileSpecs, bodyTargetSpecs []string) (map[string]api.Secret, error) {
	parsedSecrets := make(map[string]api.Secret)

	if secretFile != "" {
		secretsFromFile, err := loadSecretsFile(secretFile)
		if err != nil {
			return nil, errx.With(ErrInvalidSecret, " %q: %v", secretFile, err)
		}
		for name, secret := range secretsFromFile {
			parsedSecrets[name] = secret
		}
	}

	for _, s := range secretSpecs {
		name, secret, err := api.ParseSecret(s)
		if err != nil {
			return nil, errx.With(ErrInvalidSecret, " %q: %v", s, err)
		}
		parsedSecrets[name] = secret
	}

	// Dateibasierte Secrets: der Wert wird pro Request gelesen, nicht beim Start
	// eingefroren. Für Credentials, die während der Laufzeit rotieren.
	for _, s := range secretFromFileSpecs {
		name, secret, err := api.ParseSecretFile(s)
		if err != nil {
			return nil, errx.With(ErrInvalidSecret, " %q: %v", s, err)
		}
		if _, dup := parsedSecrets[name]; dup {
			return nil, errx.With(ErrInvalidSecret, " %q: also given via --secret", name)
		}
		parsedSecrets[name] = secret
	}

	for _, s := range placeholderSpecs {
		name, placeholder, err := api.ParseSecretPlaceholder(s)
		if err != nil {
			return nil, errx.With(ErrInvalidSecret, " %q: %v", s, err)
		}

		secret, ok := parsedSecrets[name]
		if !ok {
			return nil, errx.With(ErrInvalidSecret, " placeholder %q references unknown secret %q", s, name)
		}
		secret.Placeholder = placeholder
		parsedSecrets[name] = secret
	}

	// Opt a secret into request-body substitution for a METHOD PATH-REGEX
	// target (e.g. "GUESTOO_PW=POST /auth/"). Validated below along with the
	// placeholders.
	for _, s := range bodyTargetSpecs {
		name, target, err := api.ParseSecretBodyTarget(s)
		if err != nil {
			return nil, errx.With(ErrInvalidSecret, " %q: %v", s, err)
		}

		secret, ok := parsedSecrets[name]
		if !ok {
			return nil, errx.With(ErrInvalidSecret, " body target %q references unknown secret %q", s, name)
		}
		secret.ReplaceInBody = append(secret.ReplaceInBody, target)
		parsedSecrets[name] = secret
	}

	if len(parsedSecrets) == 0 {
		return nil, nil
	}

	if err := api.ValidateSecretPlaceholders(parsedSecrets); err != nil {
		return nil, errx.With(ErrInvalidSecret, " %v", err)
	}
	if err := api.ValidateSecretBodyTargets(parsedSecrets); err != nil {
		return nil, errx.With(ErrInvalidSecret, " %v", err)
	}

	return parsedSecrets, nil
}

func loadSecretsFile(path string) (map[string]api.Secret, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var secrets map[string]api.Secret
	if err := json.Unmarshal(data, &secrets); err != nil {
		return nil, err
	}

	for name, secret := range secrets {
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("secret name cannot be empty")
		}
		if len(secret.Hosts) == 0 {
			return nil, fmt.Errorf("secret %q must specify at least one host", name)
		}
		trimmedHosts := make([]string, 0, len(secret.Hosts))
		for _, host := range secret.Hosts {
			host = strings.TrimSpace(host)
			if host == "" {
				return nil, fmt.Errorf("secret %q has an empty host entry", name)
			}
			trimmedHosts = append(trimmedHosts, host)
		}
		if secret.Value == "" {
			return nil, fmt.Errorf("secret %q must specify a value", name)
		}
		// Mutate the decoded value in place rather than rebuilding it field by
		// field, so fields like ReplaceInBody are not silently dropped.
		secret.Placeholder = strings.TrimSpace(secret.Placeholder)
		secret.Hosts = trimmedHosts
		secrets[name] = secret
	}

	return secrets, nil
}

func validateDetachFlags(detach, tty, interactive bool) error {
	if detach && (tty || interactive) {
		return fmt.Errorf("--detach cannot be combined with -t/--tty or -i/--interactive")
	}
	return nil
}

func startDetachedRun() error {
	exePath, err := os.Executable()
	if err != nil {
		return errx.Wrap(ErrResolveExecutable, err)
	}
	childArgs := detachedChildArgs(os.Args[1:])

	nullFile, err := os.OpenFile(os.DevNull, os.O_RDWR, 0600)
	if err != nil {
		return errx.Wrap(ErrPrepareDetachedIO, err)
	}
	defer nullFile.Close()

	child := exec.Command(exePath, childArgs...)
	child.Stdin = nullFile
	child.Stdout = nullFile
	child.Stderr = nullFile
	child.Env = os.Environ()
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := child.Start(); err != nil {
		return errx.Wrap(ErrStartDetachedRun, err)
	}
	pid := child.Process.Pid
	_ = child.Process.Release()

	vmID, err := waitDetachedVMID(pid)
	if err != nil {
		return err
	}
	fmt.Println(vmID)
	return nil
}

func detachedChildArgs(args []string) []string {
	splitAt := len(args)
	for i, arg := range args {
		if arg == "--" {
			splitAt = i
			break
		}
	}

	cliArgs := args[:splitAt]
	tail := args[splitAt:]

	out := make([]string, 0, len(cliArgs)+2+len(tail))
	out = append(out, cliArgs...)
	out = append(out, "--detach=false")
	out = append(out, "--rm=false")
	out = append(out, tail...)
	return out
}

func waitDetachedVMID(pid int) (string, error) {
	mgr := state.NewManager()
	ticker := time.NewTicker(detachedVMPollInterval)
	defer ticker.Stop()

	for {
		states, err := mgr.List()
		if err == nil {
			for _, vmState := range states {
				if vmState.PID == pid && vmState.Status == "running" {
					return vmState.ID, nil
				}
			}
		}
		if !isProcessRunning(pid) {
			return "", errx.With(ErrFindDetachedVM, " for detached process pid=%d", pid)
		}

		<-ticker.C
	}
}

func isProcessRunning(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func runInteractive(ctx context.Context, sb *sandbox.Sandbox, command, workdir string) int {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "Error: -it requires a TTY")
		return 1
	}

	cols, rows, err := term.GetSize(int(os.Stdin.Fd()))
	if err != nil {
		rows, cols = 24, 80
	}

	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error setting raw mode: %v\n", err)
		return 1
	}
	defer term.Restore(int(os.Stdin.Fd()), oldState)

	resizeCh, stopResize := watchTerminalResize(int(os.Stdin.Fd()))
	defer stopResize()

	interactiveMachine, ok := sb.Machine().(vm.InteractiveMachine)
	if !ok {
		fmt.Fprintln(os.Stderr, "Error: interactive mode not supported on this backend")
		return 1
	}

	opts := sb.PrepareExecEnv()
	if workdir != "" {
		opts.WorkingDir = workdir
	}

	exitCode, err := interactiveMachine.ExecInteractive(ctx, command, opts, uint16(rows), uint16(cols), os.Stdin, os.Stdout, resizeCh)
	if err != nil {
		term.Restore(int(os.Stdin.Fd()), oldState)
		fmt.Fprintf(os.Stderr, "\nError: %v\n", err)
		return 1
	}

	return exitCode
}

func openVMLogAppender(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
}

func parseDiskMountSpec(spec string) (api.DiskMount, error) {
	parts := strings.SplitN(spec, ":", 3)
	if len(parts) < 2 || len(parts) > 3 {
		return api.DiskMount{}, fmt.Errorf("expected format host_path:guest_mount[:option[,option...]] or @volume_name:guest_mount[:option[,option...]]")
	}

	hostPath := strings.TrimSpace(parts[0])
	guestMount := strings.TrimSpace(parts[1])
	if hostPath == "" || guestMount == "" {
		return api.DiskMount{}, fmt.Errorf("host_path and guest_mount are required")
	}

	if strings.HasPrefix(hostPath, "@") {
		volumeName := strings.TrimSpace(strings.TrimPrefix(hostPath, "@"))
		if volumeName == "" {
			return api.DiskMount{}, fmt.Errorf("volume name is required after '@'")
		}
		path, err := findNamedVolume(volumeName)
		if err != nil {
			return api.DiskMount{}, err
		}
		hostPath = path
	} else {
		if !filepath.IsAbs(hostPath) {
			abs, err := filepath.Abs(hostPath)
			if err != nil {
				return api.DiskMount{}, err
			}
			hostPath = abs
		}
		if _, err := os.Stat(hostPath); err != nil {
			return api.DiskMount{}, fmt.Errorf("host path does not exist: %s", hostPath)
		}
	}

	if err := api.ValidateGuestMount(guestMount); err != nil {
		return api.DiskMount{}, err
	}

	readonly := false
	var ownerUID *uint32
	var ownerGID *uint32
	if len(parts) == 3 {
		for _, rawOption := range strings.Split(parts[2], ",") {
			option := strings.TrimSpace(rawOption)
			key, value, hasValue := strings.Cut(option, "=")
			key = strings.ToLower(strings.TrimSpace(key))
			value = strings.TrimSpace(value)

			switch key {
			case "":
				continue
			case api.MountOptionReadonlyShort, api.MountOptionReadonly:
				if hasValue {
					return api.DiskMount{}, unknownDiskMountOption(option)
				}
				readonly = true
			case "rw":
				if hasValue {
					return api.DiskMount{}, unknownDiskMountOption(option)
				}
				readonly = false
			case "uid":
				if !hasValue {
					return api.DiskMount{}, unknownDiskMountOption(option)
				}
				uid, err := parseDiskOwnerID("uid", value)
				if err != nil {
					return api.DiskMount{}, err
				}
				ownerUID = &uid
			case "gid":
				if !hasValue {
					return api.DiskMount{}, unknownDiskMountOption(option)
				}
				gid, err := parseDiskOwnerID("gid", value)
				if err != nil {
					return api.DiskMount{}, err
				}
				ownerGID = &gid
			default:
				return api.DiskMount{}, unknownDiskMountOption(option)
			}
		}
	}
	if readonly && (ownerUID != nil || ownerGID != nil) {
		return api.DiskMount{}, fmt.Errorf("disk ownership options require a writable mount")
	}

	return api.DiskMount{
		HostPath:   hostPath,
		GuestMount: guestMount,
		ReadOnly:   readonly,
		OwnerUID:   ownerUID,
		OwnerGID:   ownerGID,
	}, nil
}

func unknownDiskMountOption(option string) error {
	return fmt.Errorf("unknown disk option %q (use 'ro', 'readonly', 'rw', 'uid=UID', or 'gid=GID')", option)
}

func parseDiskOwnerID(name string, value string) (uint32, error) {
	if value == "" {
		return 0, fmt.Errorf("invalid disk owner: %s cannot be empty", name)
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid disk owner: %s %q must be an unsigned 32-bit integer: %w", name, value, err)
	}
	return uint32(parsed), nil
}

func diskMountShadowedByWorkspace(guestMount, workspace string) bool {
	if strings.TrimSpace(workspace) == "" {
		return false
	}
	return api.ValidateGuestPathWithinWorkspace(guestMount, workspace) == nil
}
