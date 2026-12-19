package api

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func authFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestParseUpstreamProxies_Valid(t *testing.T) {
	path := authFile(t, "user-rotate:pw\n")
	proxies, err := ParseUpstreamProxies(
		[]string{"http://P.Webshare.io:80@youtube.com,*.youtube.com, *.googlevideo.com"},
		[]string{"p.webshare.io:80=" + path},
	)
	require.NoError(t, err)
	require.Len(t, proxies, 1)
	assert.Equal(t, []string{"youtube.com", "*.youtube.com", "*.googlevideo.com"}, proxies[0].Hosts)
	assert.Equal(t, path, proxies[0].AuthFile)
	addr, err := proxies[0].Address()
	require.NoError(t, err)
	assert.Equal(t, "p.webshare.io:80", addr)
}

func TestParseUpstreamProxies_DefaultPort(t *testing.T) {
	proxies, err := ParseUpstreamProxies([]string{"http://proxy.example@a.example"}, nil)
	require.NoError(t, err)
	addr, _ := proxies[0].Address()
	assert.Equal(t, "proxy.example:80", addr)
}

func TestParseUpstreamProxies_Refusals(t *testing.T) {
	good := authFile(t, "u:p")
	cases := map[string]struct {
		specs, auth []string
	}{
		"no hosts":               {specs: []string{"http://p.example:80"}},
		"empty host":             {specs: []string{"http://p.example:80@a.example,,b.example"}},
		"https proxy":            {specs: []string{"https://p.example:443@a.example"}},
		"socks proxy":            {specs: []string{"socks5://p.example:1080@a.example"}},
		"path":                   {specs: []string{"http://p.example:80/x@a.example"}},
		"credentials in url":     {specs: []string{"http://user:topsecret@p.example:80@a.example"}},
		"proxy twice":            {specs: []string{"http://p.example:80@a.example", "http://p.example:80@b.example"}},
		"host through two":       {specs: []string{"http://p.example:80@a.example", "http://q.example:80@a.example"}},
		"auth for unknown proxy": {specs: []string{"http://p.example:80@a.example"}, auth: []string{"q.example:80=" + good}},
		"auth without =":         {specs: []string{"http://p.example:80@a.example"}, auth: []string{good}},
		"auth file missing":      {specs: []string{"http://p.example:80@a.example"}, auth: []string{"p.example:80=" + filepath.Join(t.TempDir(), "absent")}},
		"auth file empty":        {specs: []string{"http://p.example:80@a.example"}, auth: []string{"p.example:80=" + authFile(t, " \n")}},
		"auth file no colon":     {specs: []string{"http://p.example:80@a.example"}, auth: []string{"p.example:80=" + authFile(t, "justatoken")}},
		"auth twice":             {specs: []string{"http://p.example:80@a.example"}, auth: []string{"p.example:80=" + good, "p.example:80=" + good}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseUpstreamProxies(c.specs, c.auth)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidConfig), err.Error())
			assert.NotContains(t, err.Error(), "topsecret")
		})
	}
}

func TestValidateUpstreamProxies_NeverEchoesAuthContent(t *testing.T) {
	path := authFile(t, "no-colon-secret-value")
	err := ValidateUpstreamProxies([]UpstreamProxy{{URL: "http://p.example:80", Hosts: []string{"a.example"}, AuthFile: path}})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "no-colon-secret-value")
}

func TestNetworkConfigValidate_UpstreamProxies(t *testing.T) {
	n := &NetworkConfig{UpstreamProxies: []UpstreamProxy{{URL: "http://p.example", Hosts: nil}}}
	assert.ErrorIs(t, n.Validate(), ErrInvalidConfig)

	n = &NetworkConfig{NoNetwork: true, UpstreamProxies: []UpstreamProxy{{URL: "http://p.example", Hosts: []string{"a.example"}}}}
	assert.ErrorIs(t, n.Validate(), ErrInvalidConfig)

	n = &NetworkConfig{AllowedHosts: []string{"a.example"}, UpstreamProxies: []UpstreamProxy{{URL: "http://p.example", Hosts: []string{"a.example"}}}}
	assert.NoError(t, n.Validate())
}
