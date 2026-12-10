package policy

import (
	"context"
	"net"
	"testing"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitPatternPort(t *testing.T) {
	tests := []struct {
		entry string
		host  string
		port  int
	}{
		{"api.example.com", "api.example.com", 0},
		{"api.example.com:443", "api.example.com", 443},
		{"*.example.com:8443", "*.example.com", 8443},
		{"10.0.0.5", "10.0.0.5", 0},
		{"10.0.0.5:2201", "10.0.0.5", 2201},
		{"[2001:db8::1]:443", "2001:db8::1", 443},
		{"2001:db8::1", "2001:db8::1", 0},
		{"host:notaport", "host:notaport", 0},
		{"host:70000", "host:70000", 0},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			host, port := splitPatternPort(tt.entry)
			assert.Equal(t, tt.host, host)
			assert.Equal(t, tt.port, port)
		})
	}
}

func TestEngine_IsEndpointAllowed_PortEntries(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"192.168.2.102:2201", "api.example.com", "[2001:db8::1]:443"},
	})

	assert.True(t, engine.IsEndpointAllowed("192.168.2.102", 2201), "listed port")
	assert.False(t, engine.IsEndpointAllowed("192.168.2.102", 18999), "other port on the same address")
	assert.False(t, engine.IsEndpointAllowed("192.168.2.102", 0), "unknown port must not match a port entry")
	assert.True(t, engine.IsEndpointAllowed("api.example.com", 8080), "entry without port matches any port")
	assert.True(t, engine.IsEndpointAllowed("2001:db8::1", 443))
	assert.False(t, engine.IsEndpointAllowed("2001:db8::1", 22))
	assert.True(t, engine.IsHostAllowed("192.168.2.102:2201"), "host:port form")
	assert.False(t, engine.IsHostAllowed("192.168.2.102:22"))
}

func TestDeniedClass(t *testing.T) {
	own := net.ParseIP("192.168.2.102")
	tests := []struct {
		ip    string
		class string
	}{
		{"127.0.0.1", "loopback"},
		{"::ffff:127.0.0.1", "loopback"},
		{"::1", "loopback"},
		{"169.254.169.254", "link-local"},
		{"100.100.100.200", "cloud metadata"},
		{"0.0.0.0", "unspecified"},
		{"192.168.2.102", "this host's"},
		{"10.0.0.1", ""},
		{"192.168.2.50", ""},
		{"140.82.112.3", ""},
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			assert.Equal(t, tt.class, deniedClass(net.ParseIP(tt.ip), []net.IP{own}))
		})
	}
}

func TestDialAddress_GuardOffDialsByName(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{AllowedHosts: []string{"localhost"}})

	addr, err := engine.DialAddress(context.Background(), "localhost", 80)
	require.NoError(t, err)
	assert.Equal(t, "localhost:80", addr)
}

func TestDialAddress_GuardRefusesLoopbackName(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts:     []string{"localhost"},
		GuardResolvedIPs: true,
	})

	_, err := engine.DialAddress(context.Background(), "localhost", 80)
	require.ErrorIs(t, err, ErrResolvedAddressDenied)
	assert.Contains(t, err.Error(), "loopback")
}

func TestDialAddress_GuardHonoursLiteralEntry(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts:     []string{"localhost", "127.0.0.1:8080", "::1:8080"},
		GuardResolvedIPs: true,
	})

	addr, err := engine.DialAddress(context.Background(), "localhost", 8080)
	require.NoError(t, err)
	host, port, _ := net.SplitHostPort(addr)
	assert.True(t, net.ParseIP(host).IsLoopback())
	assert.Equal(t, "8080", port)

	_, err = engine.DialAddress(context.Background(), "localhost", 9090)
	assert.ErrorIs(t, err, ErrResolvedAddressDenied, "the literal entry covers its own port only")
}

func TestDialAddress_GuardPassesLiterals(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts:     []string{"192.168.2.102:2201"},
		GuardResolvedIPs: true,
	})

	addr, err := engine.DialAddress(context.Background(), "192.168.2.102", 2201)
	require.NoError(t, err)
	assert.Equal(t, "192.168.2.102:2201", addr)
}

func TestHostAddresses_ExtendTheGuardsOwnAddresses(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{HostAddresses: []string{"192.168.1.20", "[2001:db8::7]", "not-an-ip"}})

	extra := engine.hostAddresses()
	require.Len(t, extra, 2, "invalid entries are skipped")
	assert.Equal(t, "this host's", deniedClass(net.ParseIP("192.168.1.20"), extra))
	assert.Equal(t, "this host's", deniedClass(net.ParseIP("2001:db8::7"), extra))
	assert.Equal(t, "", deniedClass(net.ParseIP("192.168.1.21"), extra))
}

// Patch 11: a wildcard entry never grants a protected address.

// stubLookup answers DialAddress lookups from a fixed table for the test.
func stubLookup(t *testing.T, table map[string][]string) {
	t.Helper()
	orig := lookupIPAddr
	lookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		ips, ok := table[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		out := make([]net.IPAddr, 0, len(ips))
		for _, s := range ips {
			out = append(out, net.IPAddr{IP: net.ParseIP(s)})
		}
		return out, nil
	}
	t.Cleanup(func() { lookupIPAddr = orig })
}

func TestEndpointRefusal_WildcardSkipsProtectedLiterals(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts:  []string{"*", "192.168.2.111:2201"},
		HostAddresses: []string{"203.0.113.7"},
	})

	assert.Empty(t, engine.EndpointRefusal("140.82.112.3", 443), "public literal through *")
	assert.Empty(t, engine.EndpointRefusal("192.168.2.111", 2201), "listed literal with its port")
	assert.Equal(t, ReasonWildcardProtected, engine.EndpointRefusal("192.168.2.111", 8080), "other port on the listed address")

	for _, ip := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.9", "100.64.0.1", "fd00::1",
		"169.254.169.254", "::ffff:192.168.0.1", "::1", "203.0.113.7",
	} {
		assert.Equal(t, ReasonWildcardProtected, engine.EndpointRefusal(ip, 443), ip)
		assert.False(t, engine.IsEndpointAllowed(ip, 443), ip)
	}

	// The host's own interface addresses count as protected too.
	if own := localAddresses(); len(own) > 0 {
		assert.Equal(t, ReasonWildcardProtected, engine.EndpointRefusal(own[0].String(), 443))
	}

	assert.Empty(t, engine.EndpointRefusal("fritz.box", 80), "names are judged at dial time")
}

func TestEndpointRefusal_ExactLiteralStillOpens(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{AllowedHosts: []string{"*.github.com", "10.0.0.5"}})

	assert.Empty(t, engine.EndpointRefusal("10.0.0.5", 22))
	assert.Equal(t, ReasonNotAllowed, engine.EndpointRefusal("10.0.0.6", 22))
	assert.Equal(t, ReasonNotAllowed, engine.EndpointRefusal("example.org", 443))
}

func TestDialAddress_WildcardOnlyNameRefusesPrivate(t *testing.T) {
	stubLookup(t, map[string][]string{
		"fritz.box":      {"192.168.178.1"},
		"api.github.com": {"140.82.112.6"},
		"mixed.example":  {"10.0.0.8", "93.184.215.14"},
		"cgnat.example":  {"100.64.1.1"},
		"ula.example":    {"fd00::1"},
	})

	for _, guard := range []bool{true, false} {
		engine := NewEngine(&api.NetworkConfig{
			AllowedHosts:     []string{"*", "*.github.com"},
			GuardResolvedIPs: guard,
		})
		for _, name := range []string{"fritz.box", "cgnat.example", "ula.example"} {
			_, err := engine.DialAddress(context.Background(), name, 443)
			require.ErrorIs(t, err, ErrResolvedAddressDenied, "%s guard=%v", name, guard)
			assert.Contains(t, err.Error(), ReasonWildcardProtected)
		}

		addr, err := engine.DialAddress(context.Background(), "api.github.com", 443)
		require.NoError(t, err, "guard=%v", guard)
		assert.Equal(t, "140.82.112.6:443", addr)

		addr, err = engine.DialAddress(context.Background(), "mixed.example", 80)
		require.NoError(t, err, "guard=%v", guard)
		assert.Equal(t, "93.184.215.14:80", addr, "the public address is the one dialed")
	}
}

func TestDialAddress_ExactNameKeepsPrivate(t *testing.T) {
	stubLookup(t, map[string][]string{"fritz.box": {"192.168.178.1"}})

	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts:     []string{"*", "fritz.box"},
		GuardResolvedIPs: true,
	})
	addr, err := engine.DialAddress(context.Background(), "fritz.box", 80)
	require.NoError(t, err)
	assert.Equal(t, "192.168.178.1:80", addr)
}

func TestDialAddress_WildcardOnlyNameHonoursLiteralEntry(t *testing.T) {
	stubLookup(t, map[string][]string{"bastion.lan": {"192.168.2.111"}})

	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts:     []string{"*", "192.168.2.111:2201"},
		GuardResolvedIPs: true,
	})
	addr, err := engine.DialAddress(context.Background(), "bastion.lan", 2201)
	require.NoError(t, err)
	assert.Equal(t, "192.168.2.111:2201", addr)

	_, err = engine.DialAddress(context.Background(), "bastion.lan", 8080)
	assert.ErrorIs(t, err, ErrResolvedAddressDenied)
}

func TestProtectedClass(t *testing.T) {
	assert.Equal(t, "private", protectedClass(net.ParseIP("192.168.2.50"), nil))
	assert.Equal(t, "private", protectedClass(net.ParseIP("::ffff:10.0.0.1"), nil))
	assert.Equal(t, "loopback", protectedClass(net.ParseIP("127.0.0.1"), nil))
	assert.Equal(t, "", protectedClass(net.ParseIP("140.82.112.3"), nil))
	assert.Equal(t, "", protectedClass(net.ParseIP("172.32.0.1"), nil))
}
