package main

import (
	"github.com/spf13/pflag"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// dynamicMaskingFromFlags builds patch 12's config from --mask-registry,
// --mask-service, --mask-host and --mask-api-host; nil when none is set. A partial set is passed
// on as is, so NetworkConfig.Validate refuses it instead of masking nothing.
func dynamicMaskingFromFlags(f *pflag.FlagSet) *api.DynamicMasking {
	registry, _ := f.GetString("mask-registry")
	service, _ := f.GetString("mask-service")
	hosts, _ := f.GetStringArray("mask-host")
	apiHosts, _ := f.GetStringArray("mask-api-host")
	if registry == "" && service == "" && len(hosts) == 0 && len(apiHosts) == 0 {
		return nil
	}
	return &api.DynamicMasking{Registry: registry, Service: service, Hosts: hosts, APIHosts: apiHosts}
}
