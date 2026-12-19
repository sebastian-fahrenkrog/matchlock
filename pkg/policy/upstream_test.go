package policy

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func youtubeEngine(authFile string) *Engine {
	return NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"youtube.com", "*.youtube.com", "*.googlevideo.com", "example.com"},
		UpstreamProxies: []api.UpstreamProxy{{
			URL:      "http://p.webshare.io:80",
			Hosts:    []string{"youtube.com", "*.youtube.com", "*.googlevideo.com", "youtubei.googleapis.com"},
			AuthFile: authFile,
		}},
	})
}

func TestUpstreamRoute_MatchesExactAndWildcard(t *testing.T) {
	e := youtubeEngine("")
	for _, host := range []string{"youtube.com", "www.youtube.com", "WWW.YouTube.com.", "rr1---sn-x.googlevideo.com", "youtubei.googleapis.com"} {
		r := e.UpstreamRoute(host)
		if assert.NotNil(t, r, host) {
			assert.Equal(t, "p.webshare.io:80", r.Proxy)
		}
	}
	for _, host := range []string{"example.com", "googlevideo.com", "notyoutube.com", "googleapis.com", ""} {
		assert.Nil(t, e.UpstreamRoute(host), host)
	}
}

func TestUpstreamRoute_NoneConfigured(t *testing.T) {
	assert.Nil(t, NewEngine(&api.NetworkConfig{AllowedHosts: []string{"*"}}).UpstreamRoute("youtube.com"))
}

func TestUpstreamRoute_ProxyAuthorizationReadsAndRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth")
	require.NoError(t, os.WriteFile(path, []byte("user-rotate:pw1\n"), 0o600))
	r := youtubeEngine(path).UpstreamRoute("youtube.com")
	require.NotNil(t, r)

	got, err := r.ProxyAuthorization()
	require.NoError(t, err)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("user-rotate:pw1")), got)

	require.NoError(t, os.WriteFile(path, []byte("user-rotate:pw2"), 0o600))
	got, err = r.ProxyAuthorization()
	require.NoError(t, err)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("user-rotate:pw2")), got)

	// A briefly missing file keeps the last good value.
	require.NoError(t, os.Remove(path))
	got, err = r.ProxyAuthorization()
	require.NoError(t, err)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("user-rotate:pw2")), got)
}

func TestUpstreamRoute_NoAuthFileNoHeader(t *testing.T) {
	r := youtubeEngine("").UpstreamRoute("youtube.com")
	require.NotNil(t, r)
	got, err := r.ProxyAuthorization()
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestUpstreamRoute_MissingFileWithoutLastValueFails(t *testing.T) {
	r := youtubeEngine(filepath.Join(t.TempDir(), "absent")).UpstreamRoute("youtube.com")
	require.NotNil(t, r)
	_, err := r.ProxyAuthorization()
	assert.Error(t, err)
}
