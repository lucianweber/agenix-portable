package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	tests := []struct {
		name     string
		injected string
		info     *debug.BuildInfo
		want     string
	}{
		{name: "no metadata", want: "dev"},
		{name: "empty metadata", info: &debug.BuildInfo{}, want: "dev"},
		{name: "development build", info: moduleInfo("(devel)"), want: "dev"},
		{name: "tagged install", info: moduleInfo("v0.4.1"), want: "0.4.1"},
		{name: "prerelease", info: moduleInfo("v0.4.1-rc.1"), want: "0.4.1-rc.1"},
		{name: "pseudo version", info: moduleInfo("v0.4.1-0.20261209000000-0123456789ab"), want: "0.4.1-0.20261209000000-0123456789ab"},
		{name: "release override", injected: "0.4.1", info: moduleInfo("v0.4.0"), want: "0.4.1"},
		{name: "snapshot override", injected: "0.4.1-SNAPSHOT-0123456", info: moduleInfo("(devel)"), want: "0.4.1-SNAPSHOT-0123456"},
		{name: "override without metadata", injected: "0.4.1", want: "0.4.1"},
		{name: "explicit dev override", injected: "dev", info: moduleInfo("v0.4.1"), want: "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.injected, tt.info); got != tt.want {
				t.Fatalf("resolveVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

func moduleInfo(version string) *debug.BuildInfo {
	return &debug.BuildInfo{Main: debug.Module{Version: version}}
}
