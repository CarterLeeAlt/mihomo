package keepalive_test

import (
	"net"
	"runtime"
	"testing"

	"github.com/metacubex/mihomo/component/keepalive"
	"github.com/metacubex/mihomo/config"
	"github.com/stretchr/testify/require"
)

func TestPlatformKeepAliveDefaultAndExplicitYAML(t *testing.T) {
	initial := keepalive.DisableKeepAlive()
	t.Cleanup(func() { keepalive.SetDisableKeepAlive(initial) })
	wantDisabled := runtime.GOOS == "android"
	require.Equal(t, wantDisabled, initial)
	for _, test := range []struct {
		name     string
		yaml     string
		disabled bool
	}{
		{name: "omitted", yaml: "{}", disabled: wantDisabled},
		{name: "disabled", yaml: "disable-keep-alive: true", disabled: true},
		{name: "enabled", yaml: "disable-keep-alive: false", disabled: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := config.UnmarshalRawConfig([]byte(test.yaml))
			require.NoError(t, err)
			require.Equal(t, test.disabled, raw.DisableKeepAlive)
			keepalive.SetDisableKeepAlive(raw.DisableKeepAlive)
			require.Equal(t, test.disabled, keepalive.DisableKeepAlive())
			dialer := new(net.Dialer)
			keepalive.SetNetDialer(dialer)
			require.Equal(t, test.disabled, dialer.KeepAlive < 0)
		})
	}
}
