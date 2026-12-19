package main

import (
	"github.com/spf13/pflag"

	"github.com/jingkaihe/matchlock/pkg/api"
)

const (
	upstreamProxyHelp         = "Route the proxy's own connections for these hosts through an HTTP proxy, invisible to the guest (http://proxy:port@host1,host2; repeatable, patch 14)"
	upstreamProxyAuthFileHelp = "File with user:password for an --upstream-proxy, read on the host and sent only to the proxy (PROXYHOST:PORT=/path; repeatable)"
)

// addUpstreamProxyFlags registers patch 14's flags. Both are StringArray: a
// StringSlice would split the host list at its commas.
func addUpstreamProxyFlags(f *pflag.FlagSet) {
	f.StringArray("upstream-proxy", nil, upstreamProxyHelp)
	f.StringArray("upstream-proxy-auth-file", nil, upstreamProxyAuthFileHelp)
}

// upstreamProxiesFromFlags parses --upstream-proxy and
// --upstream-proxy-auth-file; a bad spec or an unreadable auth file aborts the
// start, as a missing --secret-from-file does.
func upstreamProxiesFromFlags(f *pflag.FlagSet) ([]api.UpstreamProxy, error) {
	specs, _ := f.GetStringArray("upstream-proxy")
	authSpecs, _ := f.GetStringArray("upstream-proxy-auth-file")
	return api.ParseUpstreamProxies(specs, authSpecs)
}
