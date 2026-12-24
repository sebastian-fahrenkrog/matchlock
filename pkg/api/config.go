package api

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jingkaihe/matchlock/internal/errx"
)

// DefaultWorkspace is the conventional mount point for the VFS in the guest.
// VFS is now opt-in and this path is used only when explicitly configured.
const DefaultWorkspace = "/workspace"

const (
	DefaultCPUs                   = 1
	DefaultMemoryMB               = 512
	DefaultDiskSizeMB             = 5120
	DefaultTimeoutSeconds         = 300
	DefaultNetworkMTU             = 1500
	DefaultGracefulShutdownPeriod = 0
)

type ImageConfig struct {
	User       string            `json:"user,omitempty"`
	WorkingDir string            `json:"working_dir,omitempty"`
	Entrypoint []string          `json:"entrypoint,omitempty"`
	Cmd        []string          `json:"cmd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
}

type Config struct {
	ID         string `json:"id,omitempty"`
	Image      string `json:"image,omitempty"`
	Privileged bool   `json:"privileged,omitempty"`
	// AllowSudo skips only no_new_privs in the guest so setuid binaries such
	// as sudo work. Capability drops and seccomp stay (see FORK.md, patch 18).
	AllowSudo bool `json:"allow_sudo,omitempty"`
	// RootfsUpper is a host path to a persistent overlay upper image. It is
	// created on first use, reused afterwards and never deleted by matchlock.
	RootfsUpper string `json:"rootfs_upper,omitempty"`
	// RootfsProtect lists guest paths reset to the image on every start of a
	// persistent upper ("*" allowed at the end of the last element).
	RootfsProtect []string      `json:"rootfs_protect,omitempty"`
	Kernel        *KernelConfig `json:"kernel,omitempty"`
	// LaunchEntrypoint starts image ENTRYPOINT/CMD in detached mode during create.
	// This is used by SDK `launch` convenience helpers.
	LaunchEntrypoint bool              `json:"launch_entrypoint,omitempty"`
	Resources        *Resources        `json:"resources,omitempty"`
	Network          *NetworkConfig    `json:"network,omitempty"`
	VFS              *VFSConfig        `json:"vfs,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	ExtraDisks       []DiskMount       `json:"extra_disks,omitempty"`
	ImageCfg         *ImageConfig      `json:"image_config,omitempty"`
}

// DiskMount describes a persistent ext4 disk image to attach as a block device.
type DiskMount struct {
	HostPath   string  `json:"host_path"`
	GuestMount string  `json:"guest_mount"`
	ReadOnly   bool    `json:"readonly,omitempty"`
	OwnerUID   *uint32 `json:"owner_uid,omitempty"`
	OwnerGID   *uint32 `json:"owner_gid,omitempty"`
}

var validGuestMountPath = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]+$`)

// ValidateGuestMount checks that a guest mount path is safe for use in
// kernel cmdline args and shell scripts.
func ValidateGuestMount(path string) error {
	if !validGuestMountPath.MatchString(path) {
		return fmt.Errorf("invalid guest mount path %q: must be absolute and contain only alphanumeric, '/', '_', '.', '-'", path)
	}
	return nil
}

type Resources struct {
	CPUs           float64       `json:"cpus,omitempty"`
	MemoryMB       int           `json:"memory_mb,omitempty"`
	DiskSizeMB     int           `json:"disk_size_mb,omitempty"`
	TimeoutSeconds int           `json:"timeout_seconds,omitempty"`
	Timeout        time.Duration `json:"-"`
}

// DefaultDNSServers are used when no custom DNS servers are configured.
var DefaultDNSServers = []string{"8.8.8.8", "8.8.4.4"}

type HostIPMapping struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
}

type NetworkConfig struct {
	AllowedHosts    []string                   `json:"allowed_hosts,omitempty"`
	AddHosts        []HostIPMapping            `json:"add_hosts,omitempty"`
	BlockPrivateIPs bool                       `json:"block_private_ips,omitempty"`
	NoNetwork       bool                       `json:"no_network,omitempty"`
	Intercept       bool                       `json:"intercept,omitempty"`
	Interception    *NetworkInterceptionConfig `json:"interception,omitempty"`
	Secrets         map[string]Secret          `json:"secrets,omitempty"`
	PolicyScript    string                     `json:"policy_script,omitempty"`
	DNSServers      []string                   `json:"dns_servers,omitempty"`
	Hostname        string                     `json:"hostname,omitempty"`
	MTU             int                        `json:"mtu,omitempty"`
	// RecordPath schreibt jeden Austausch als JSONL dorthin — Header und Body
	// inklusive, aber mit Platzhaltern statt Credentials.
	RecordPath string `json:"record_path,omitempty"`
	// GuardResolvedIPs makes the proxy resolve allowed hostnames itself and
	// refuse loopback, link-local, metadata and this host's own addresses
	// unless that address is allowed as a literal.
	GuardResolvedIPs bool `json:"guard_resolved_ips,omitempty"`
	// DNSAllowlist answers guest DNS queries only for names that match the
	// allowlist and refuses the rest.
	DNSAllowlist bool `json:"dns_allowlist,omitempty"`
	// HostAddresses are further addresses the resolved-IP guard treats as
	// "this host's". The VM backends run the proxy on the host itself, where
	// the interface list already holds them; the gate runs in a container,
	// whose interfaces do not include the host's LAN address.
	HostAddresses []string `json:"host_addresses,omitempty"`
	// DenyRequests refuses single requests on hosts the allowlist admits,
	// before any secret is put in (patch 10). One entry per rule:
	// "METHOD HOST PATH-REGEX" -- METHOD upper-case or "*" for any, HOST a
	// glob as in AllowedHosts, PATH-REGEX matched against the cleaned,
	// lower-cased request path (no query). Meant for endpoints that mint a
	// credential on a host the sandbox has to reach anyway: a GitHub deploy
	// key, a runner registration token, a webhook. An entry that does not
	// parse fails Validate, so a broken deny never turns into no deny.
	DenyRequests []string `json:"deny_requests,omitempty"`
	// AllowRequests narrows a host to the listed request shapes, query, headers,
	// cookies and body included (patch 17). A host no entry names is unaffected.
	AllowRequests []AllowRequest `json:"allow_requests,omitempty"`
	// DynamicMasking masks secrets found at runtime (patch 12, sandburg's
	// secretMasking): responses from Hosts are scanned by an external masker
	// and placeholders from its registry are restored towards their source host.
	DynamicMasking *DynamicMasking `json:"dynamic_masking,omitempty"`
	// UpstreamProxies route the proxy's own connections for some hosts through
	// an HTTP proxy (patch 14); the guest notices nothing.
	UpstreamProxies []UpstreamProxy `json:"upstream_proxies,omitempty"`
}

// DynamicMasking configures patch 12. The masker (sandburg's bastion) owns
// detection and the registry; the proxy only asks it and reads the registry.
type DynamicMasking struct {
	// Registry is the JSON file of found values the masker writes:
	// {"entries": [{"placeholder", "value", "sources": [host...]}]}. It is
	// re-read whenever it changes.
	Registry string `json:"registry"`
	// Service is the masker's unix socket. One newline-terminated JSON request
	// per response: {"source": host, "data": base64} -> {"data": base64,
	// "masked": n, "binary": bool, "error": "..."}.
	Service string `json:"service"`
	// Hosts whose responses are scanned (exact names or path.Match globs).
	Hosts []string `json:"hosts"`
	// APIHosts are model endpoints (sandburg's apiMasking): the body of a
	// request to their /v1/messages is masked by the service before it leaves
	// ({"mode": "api", ...}), and placeholders of values the guest itself sent
	// (source DynamicMaskGuestSource) are restored in the model's answer.
	APIHosts []string `json:"api_hosts,omitempty"`
	// Limit is the most bytes held for one scan; a larger text response is
	// refused. 0 means DefaultDynamicMaskLimit.
	Limit int64 `json:"limit,omitempty"`
}

// DefaultDynamicMaskLimit matches the bastion's output limit.
const DefaultDynamicMaskLimit = 16 << 20

// DynamicMaskAPILimit is the largest model request held to be masked: the
// Messages API's own request limit (32 MB).
const DynamicMaskAPILimit = 32 << 20

// DynamicMaskGuestSource is the registry source of a value the guest sent to a
// model endpoint. Only such placeholders are restored in the model's answer:
// the guest held those values already; one found on a host stays a placeholder.
const DynamicMaskGuestSource = "(vm)"

// Validate refuses a DynamicMasking that would silently mask nothing.
func (d *DynamicMasking) Validate() error {
	if d == nil {
		return nil
	}
	if d.Registry == "" || d.Service == "" {
		return errx.With(ErrInvalidConfig, ": dynamic masking needs a registry and a service socket")
	}
	if len(d.Hosts) == 0 && len(d.APIHosts) == 0 {
		return errx.With(ErrInvalidConfig, ": dynamic masking needs at least one host to scan or model endpoint to mask")
	}
	return nil
}

// ValidateDenyRequests checks every DenyRequests entry: three fields, a
// method that is "*", letters only or "!" and a list, a host, a path regexp that compiles.
func ValidateDenyRequests(entries []string) error {
	for _, entry := range entries {
		if _, _, _, err := ParseDenyRequest(entry); err != nil {
			return err
		}
	}
	return nil
}

// ParseDenyRequest splits a DenyRequests entry into method (upper-cased, "*"
// for any, "!GET,HEAD" for every method but those), host glob and compiled path
// regexp.
func ParseDenyRequest(entry string) (string, string, *regexp.Regexp, error) {
	fields := strings.Fields(entry)
	if len(fields) != 3 {
		return "", "", nil, errx.With(ErrInvalidConfig, ": deny_requests entry %q: expected \"METHOD HOST PATH-REGEX\"", entry)
	}
	method := strings.ToUpper(fields[0])
	if method != "*" {
		names := []string{method}
		if list, negated := strings.CutPrefix(method, "!"); negated {
			names = strings.Split(list, ",")
		}
		for _, name := range names {
			if name == "" || strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
				return "", "", nil, errx.With(ErrInvalidConfig, ": deny_requests entry %q: method must be letters, * or !METHOD[,METHOD...]", entry)
			}
		}
	}
	re, err := regexp.Compile(fields[2])
	if err != nil {
		return "", "", nil, errx.With(ErrInvalidConfig, ": deny_requests entry %q: %v", entry, err)
	}
	return method, fields[1], re, nil
}

// ParseBodyTarget splits a Secret.ReplaceInBody entry into method (upper-cased,
// "*" for any) and a compiled path regexp. The notation mirrors ParseDenyRequest
// without the host field, since a secret's host is already fixed by Secret.Hosts:
// "METHOD PATH-REGEX", e.g. "POST /auth/".
func ParseBodyTarget(entry string) (string, *regexp.Regexp, error) {
	fields := strings.Fields(entry)
	if len(fields) != 2 {
		return "", nil, errx.With(ErrInvalidConfig, ": replace_in_body entry %q: expected \"METHOD PATH-REGEX\"", entry)
	}
	method := strings.ToUpper(fields[0])
	if method != "*" {
		for _, r := range method {
			if r < 'A' || r > 'Z' {
				return "", nil, errx.With(ErrInvalidConfig, ": replace_in_body entry %q: method must be letters or *", entry)
			}
		}
	}
	re, err := regexp.Compile(fields[1])
	if err != nil {
		return "", nil, errx.With(ErrInvalidConfig, ": replace_in_body entry %q: %v", entry, err)
	}
	return method, re, nil
}

// MinBodySecretValueLen is the shortest value a body-replacement secret may
// have, counted in bytes of the value as stored (UTF-8), not in characters:
// "wörd-ab" is 7 characters but 8 bytes and passes. Bytes are what the masking
// searches for, so bytes are what decides how easily unrelated data matches.
// Response masking searches for the value in many encodings, so a short value
// matches unrelated bytes and corrupts responses (measured: a 3-byte value hit
// ~4 times in 1 MiB of random text; 8 bytes of base64-like entropy brings the
// expected hits in 1 MiB below ~10^-6). Inline values are checked at config
// time, and so is a file-backed value whose file is readable then. A file that
// only becomes readable or changes later is checked when the engine uses it
// (OnRequest refuses to substitute a shorter value, so the real value never
// leaves), so the floor holds for every source. High-entropy values well above
// this are recommended.
const MinBodySecretValueLen = 8

// ValidateSecretBodyTargets checks every ReplaceInBody entry of every secret and
// enforces the minimum length on body-secret values that can be read now.
func ValidateSecretBodyTargets(secrets map[string]Secret) error {
	for name, secret := range secrets {
		for _, entry := range secret.ReplaceInBody {
			if _, _, err := ParseBodyTarget(entry); err != nil {
				return errx.With(ErrInvalidConfig, ": secret %q: %v", name, err)
			}
		}
		if len(secret.ReplaceInBody) == 0 {
			continue
		}
		value, source := secret.Value, "inline value"
		if secret.ValueFile != "" {
			value, source = readSecretFileValue(secret.ValueFile), "value in "+secret.ValueFile
		}
		if value != "" && len(value) < MinBodySecretValueLen {
			return errx.With(ErrInvalidConfig, ": secret %q: replace_in_body requires a value of at least %d bytes, the %s has %d (response masking of a shorter value would corrupt unrelated bytes)",
				name, MinBodySecretValueLen, source, len(value))
		}
	}
	return nil
}

// readSecretFileValue returns a file-backed secret's current value the way the
// policy engine reads it (surrounding whitespace trimmed), or "" when the file
// cannot be read yet. An unreadable file is not an error here: the value may be
// provisioned after start, and the engine checks it again on use.
func readSecretFileValue(path string) string {
	content, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(content))
}

// GetDNSServers returns the configured DNS servers or defaults.
func (n *NetworkConfig) GetDNSServers() []string {
	if n != nil && len(n.DNSServers) > 0 {
		return n.DNSServers
	}
	return DefaultDNSServers
}

// GetMTU returns the configured network MTU or the default.
func (n *NetworkConfig) GetMTU() int {
	if n != nil && n.MTU > 0 {
		return n.MTU
	}
	return DefaultNetworkMTU
}

// Validate checks network config invariants.
func (n *NetworkConfig) Validate() error {
	if n == nil {
		return nil
	}
	if err := ValidateSecretPlaceholders(n.Secrets); err != nil {
		return errx.With(ErrInvalidConfig, ": %v", err)
	}
	if err := ValidateSecretBodyTargets(n.Secrets); err != nil {
		return err
	}
	if err := ValidateDenyRequests(n.DenyRequests); err != nil {
		return err
	}
	if err := ValidateAllowRequests(n.AllowRequests, n.Secrets); err != nil {
		return err
	}
	if err := n.DynamicMasking.Validate(); err != nil {
		return err
	}
	if err := ValidateUpstreamProxies(n.UpstreamProxies); err != nil {
		return err
	}
	if !n.NoNetwork {
		return nil
	}
	if len(n.AllowedHosts) > 0 {
		return errx.With(ErrInvalidConfig, ": network.no_network cannot be combined with network.allowed_hosts")
	}
	if len(n.Secrets) > 0 {
		return errx.With(ErrInvalidConfig, ": network.no_network cannot be combined with network.secrets")
	}
	if n.Intercept {
		return errx.With(ErrInvalidConfig, ": network.no_network cannot be combined with network.intercept")
	}
	if n.Interception != nil {
		return errx.With(ErrInvalidConfig, ": network.no_network cannot be combined with network.interception")
	}
	if len(n.UpstreamProxies) > 0 {
		return errx.With(ErrInvalidConfig, ": network.no_network cannot be combined with network.upstream_proxies")
	}
	return nil
}

type Secret struct {
	Value       string   `json:"value"`
	Placeholder string   `json:"placeholder,omitempty"`
	Hosts       []string `json:"hosts"`

	// ValueFile holds a path on the host that is read at request time instead
	// of using Value. Value is captured once at start, which breaks for
	// credentials that rotate while the VM runs (e.g. short-lived OAuth access
	// tokens): the guest only ever holds the placeholder and cannot refresh
	// anything itself. When set, this takes precedence over Value.
	ValueFile string `json:"value_file,omitempty"`

	// ReplaceInBody opts this secret into request-body substitution, which is
	// off by default (a server may log or echo the body, so the body stays a
	// placeholder unless a target explicitly allows it -- see the long comment
	// in pkg/policy on replaceInRequest). Each entry is a target of the form
	// "METHOD PATH-REGEX" -- the same notation as DenyRequests minus the host
	// (the host is already fixed by Hosts): METHOD upper-case or "*" for any,
	// PATH-REGEX matched against the cleaned, lower-cased request path (no
	// query), e.g. "POST /auth/". Substitution happens only when host (Hosts),
	// method and path all match, and only for application/x-www-form-urlencoded
	// and application/json bodies. Opting in also tightens the leak check (the
	// placeholder in a body that no target admits is refused with
	// ErrSecretLeak) and turns on response masking for this secret's hosts.
	ReplaceInBody []string `json:"replace_in_body,omitempty"`
}

type VFSConfig struct {
	Workspace    string                 `json:"workspace,omitempty"`
	DirectMounts map[string]DirectMount `json:"direct_mounts,omitempty"`
	Mounts       map[string]MountConfig `json:"mounts,omitempty"`
	Interception *VFSInterceptionConfig `json:"interception,omitempty"`
}

// GetWorkspace returns the configured workspace path, or empty when unset.
func (v *VFSConfig) GetWorkspace() string {
	if v != nil && v.Workspace != "" {
		return v.Workspace
	}
	return ""
}

type DirectMount struct {
	HostPath string `json:"host_path"`
	Readonly bool   `json:"readonly,omitempty"`
}

// OwnerUID / OwnerGID overrides the UID / GID reported for all files in this mount (from inside the VM)
// Only effective for host_fs mounts; setting it on memory or overlay mounts is an error.
type MountConfig struct {
	Type     string       `json:"type"`
	HostPath string       `json:"host_path,omitempty"`
	Readonly bool         `json:"readonly,omitempty"`
	Upper    *MountConfig `json:"upper,omitempty"`
	Lower    *MountConfig `json:"lower,omitempty"`
	OwnerUID *uint32      `json:"owner_uid,omitempty"`
	OwnerGID *uint32      `json:"owner_gid,omitempty"`
}

const (
	MountTypeMemory  = "memory"
	MountTypeHostFS  = "host_fs"
	MountTypeOverlay = "overlay"

	MountOptionReadonlyShort = "ro"
	MountOptionReadonly      = "readonly"
)

// GetID returns the VM ID from config. Creates a new random ID if not set.
func (c *Config) GetID() string {
	if c.ID == "" {
		c.ID = "vm-" + uuid.New().String()[:8]
	}
	return c.ID
}

// GetHostname returns hostname from config or default to ID if not set
func (c *Config) GetHostname() string {
	if c.Network != nil && c.Network.Hostname != "" {
		return c.Network.Hostname
	}
	return c.GetID()
}

// GetWorkspace returns the workspace path from config, or empty when unset.
func (c *Config) GetWorkspace() string {
	if c.VFS != nil {
		return c.VFS.GetWorkspace()
	}
	return ""
}

// HasVFSMounts reports whether VFS is enabled with at least one mount.
func (c *Config) HasVFSMounts() bool {
	return c != nil && c.VFS != nil && len(c.VFS.Mounts) > 0
}

// ValidateVFS checks VFS config invariants.
//
// Rules:
// - vfs.workspace requires at least one vfs.mounts entry
// - vfs.mounts requires a non-empty vfs.workspace
// - vfs.interception requires at least one vfs.mounts entry
// - vfs.workspace must be a safe absolute guest path
// - every vfs.mounts key must be under vfs.workspace
func (c *Config) ValidateVFS() error {
	if c == nil || c.VFS == nil {
		return nil
	}

	workspace := c.VFS.Workspace
	hasWorkspace := strings.TrimSpace(workspace) != ""
	hasMounts := len(c.VFS.Mounts) > 0
	hasInterception := c.VFS.Interception != nil

	if hasWorkspace && !hasMounts {
		return errx.With(ErrInvalidConfig, ": vfs.workspace requires at least one vfs.mounts entry")
	}
	if hasMounts && !hasWorkspace {
		return errx.With(ErrInvalidConfig, ": vfs.workspace is required when vfs.mounts is set")
	}
	if hasInterception && !hasMounts {
		return errx.With(ErrInvalidConfig, ": vfs.interception requires at least one vfs.mounts entry")
	}
	if !hasMounts {
		return nil
	}

	if err := ValidateGuestMount(workspace); err != nil {
		return errx.With(ErrInvalidConfig, ": vfs.workspace: %v", err)
	}
	if err := ValidateVFSMountsWithinWorkspace(c.VFS.Mounts, workspace); err != nil {
		return errx.With(ErrInvalidConfig, ": %v", err)
	}
	if err := ValidateVFSMountOwnership(c.VFS.Mounts); err != nil {
		return errx.With(ErrInvalidConfig, ": %v", err)
	}
	return nil
}

func DefaultConfig() *Config {
	return &Config{
		Resources: &Resources{
			CPUs:           DefaultCPUs,
			MemoryMB:       DefaultMemoryMB,
			DiskSizeMB:     DefaultDiskSizeMB,
			TimeoutSeconds: DefaultTimeoutSeconds,
		},
		Network: &NetworkConfig{
			BlockPrivateIPs: true,
			MTU:             DefaultNetworkMTU,
		},
	}
}

func (c *Config) Merge(other *Config) *Config {
	if other == nil {
		return c
	}

	result := *c
	if other.Image != "" {
		result.Image = other.Image
	}
	if other.Resources != nil {
		if result.Resources == nil {
			result.Resources = &Resources{}
		}
		if other.Resources.CPUs > 0 {
			result.Resources.CPUs = other.Resources.CPUs
		}
		if other.Resources.MemoryMB > 0 {
			result.Resources.MemoryMB = other.Resources.MemoryMB
		}
		if other.Resources.DiskSizeMB > 0 {
			result.Resources.DiskSizeMB = other.Resources.DiskSizeMB
		}
		if other.Resources.TimeoutSeconds > 0 {
			result.Resources.TimeoutSeconds = other.Resources.TimeoutSeconds
		}
	}
	if other.Network != nil {
		result.Network = other.Network
	}
	if other.VFS != nil {
		result.VFS = other.VFS
	}
	if other.Privileged {
		result.Privileged = true
	}
	if other.AllowSudo {
		result.AllowSudo = true
	}
	if other.RootfsUpper != "" {
		result.RootfsUpper = other.RootfsUpper
	}
	if len(other.RootfsProtect) > 0 {
		result.RootfsProtect = other.RootfsProtect
	}
	if other.Kernel != nil {
		result.Kernel = other.Kernel
	}
	if other.LaunchEntrypoint {
		result.LaunchEntrypoint = true
	}
	if other.Env != nil {
		result.Env = other.Env
	}
	if len(other.ExtraDisks) > 0 {
		result.ExtraDisks = other.ExtraDisks
	}
	if other.ImageCfg != nil {
		result.ImageCfg = other.ImageCfg
	}
	return &result
}

// ComposeCommand builds a shell command from image ENTRYPOINT/CMD and user-provided args.
// Follows Docker semantics: if user provides args, they replace CMD; ENTRYPOINT is always prepended.
func (ic *ImageConfig) ComposeCommand(userArgs []string) []string {
	if ic == nil {
		return userArgs
	}
	result := make([]string, len(ic.Entrypoint))
	copy(result, ic.Entrypoint)
	if len(userArgs) > 0 {
		return append(result, userArgs...)
	}
	result = append(result, ic.Cmd...)
	if len(result) == 0 {
		return nil
	}
	return result
}

func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}
