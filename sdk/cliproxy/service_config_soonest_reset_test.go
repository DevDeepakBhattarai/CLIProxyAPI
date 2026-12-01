package cliproxy

import (
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestRoutingRuntimeState_SoonestResetFirst(t *testing.T) {
	for _, raw := range []string{"soonest-reset-first", "soonest-reset", "srf", "reset-first"} {
		state := normalizedRoutingRuntimeState(&config.Config{
			Routing: internalconfig.RoutingConfig{
				Strategy:        raw,
				SessionAffinity: false,
			},
		})
		if state.strategy != "soonest-reset-first" {
			t.Fatalf("strategy(%q) = %q, want soonest-reset-first", raw, state.strategy)
		}
		sel := newRoutingSelector(state)
		if _, ok := sel.(*coreauth.SoonestResetFirstSelector); !ok {
			t.Fatalf("selector(%q) = %T, want *coreauth.SoonestResetFirstSelector", raw, sel)
		}
	}

	affinityState := normalizedRoutingRuntimeState(&config.Config{
		Routing: internalconfig.RoutingConfig{
			Strategy:        "soonest-reset-first",
			SessionAffinity: true,
		},
	})
	wrapped := newRoutingSelector(affinityState)
	if affinity, ok := wrapped.(*coreauth.SessionAffinitySelector); !ok {
		t.Fatalf("wrapped selector = %T, want *coreauth.SessionAffinitySelector", wrapped)
	} else {
		defer affinity.Stop()
	}
	if coreauth.UnwrapSoonestResetFirstSelector(wrapped) == nil {
		t.Fatal("UnwrapSoonestResetFirstSelector returned nil for SessionAffinitySelector wrapping SoonestResetFirstSelector")
	}
}
