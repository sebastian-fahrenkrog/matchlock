package main

import (
	"github.com/spf13/pflag"

	"github.com/jingkaihe/matchlock/pkg/api"
)

func addAllowRequestFlag(f *pflag.FlagSet) {
	f.StringArray("allow-request", nil, "Let only listed requests through to a host, everything else to it is refused. "+
		"JSON: {\"host\",\"methods\",\"path\",\"query\",\"headers\",\"cookies\",\"body\"} (repeatable, see docs/network-interception.md)")
}

func allowRequestsFromFlags(f *pflag.FlagSet) ([]api.AllowRequest, error) {
	entries, _ := f.GetStringArray("allow-request")
	var rules []api.AllowRequest
	for _, entry := range entries {
		rule, err := api.ParseAllowRequest(entry)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}
