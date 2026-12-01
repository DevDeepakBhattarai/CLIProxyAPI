package auth

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func unixStr(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10)
}

func TestSoonestResetFirstSelector_ClaudePrefersSoonest7dOverShorter5h(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	// Mirrors real Anthropic headers: account B has a 5h reset in 1h AND a 7d reset in 6d,
	// while account A only carries a 7d reset in 5d12h (sooner weekly expiry).
	authA := &Auth{
		ID:       "claude-a",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset":             unixStr(now.Add(132 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d-Status":            "allowed_warning",
				"Anthropic-Ratelimit-Unified-Representative-Claim": "seven_day",
				"Anthropic-Ratelimit-Unified-Reset":                unixStr(now.Add(132 * time.Hour)),
			},
		},
	}
	authB := &Auth{
		ID:       "claude-b",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset":             unixStr(now.Add(time.Hour)),
				"Anthropic-Ratelimit-Unified-5h-Status":            "allowed",
				"Anthropic-Ratelimit-Unified-7d-Reset":             unixStr(now.Add(144 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d-Status":            "allowed",
				"Anthropic-Ratelimit-Unified-Representative-Claim": "five_hour",
				"Anthropic-Ratelimit-Unified-Reset":                unixStr(now.Add(time.Hour)),
			},
		},
	}

	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{authB, authA})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-a" {
		t.Fatalf("Pick() = %q, want claude-a (soonest 7d reset)", picked.ID)
	}
}

func TestSoonestResetFirstSelector_ClaudeModelScoped7dAndSecondaryTieBreak(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	shared7d := now.Add(72 * time.Hour)
	authA := &Auth{
		ID:       "claude-a",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(shared7d),
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(4 * time.Hour)),
			},
		},
	}
	authB := &Auth{
		ID:       "claude-b",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset":        unixStr(shared7d),
				"Anthropic-Ratelimit-Unified-5h-Reset":        unixStr(now.Add(2 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d_sonnet-Reset": unixStr(now.Add(24 * time.Hour)),
			},
		},
	}

	// Same 7d reset on opus -> tie-breaks to sooner 5h reset (claude-b).
	pickedOpus, err := sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick(opus) error = %v", err)
	}
	if pickedOpus.ID != "claude-b" {
		t.Fatalf("Pick(opus) = %q, want claude-b (sooner 5h tie-break)", pickedOpus.ID)
	}

	// On sonnet, even if claude-a has a sooner 5h reset, claude-b's 7d_sonnet reset (24h) beats claude-a's 7d (72h).
	authA.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Reset"] = unixStr(now.Add(30 * time.Minute))
	pickedSonnet, err := sel.Pick(context.Background(), "claude", "claude-sonnet-4-6", cliproxyexecutor.Options{}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick(sonnet) error = %v", err)
	}
	if pickedSonnet.ID != "claude-b" {
		t.Fatalf("Pick(sonnet) = %q, want claude-b (sooner 7d_sonnet reset)", pickedSonnet.ID)
	}
}

func TestSoonestResetFirstSelector_CodexLongestActiveWindowWins(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	// Plus account: primary 5h (300m) + secondary 7d (10080m) resetting in 5 days.
	codexPlus := &Auth{
		ID:       "codex-plus",
		Provider: "codex",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"X-Codex-Primary-Window-Minutes":        "300",
				"X-Codex-Primary-Reset-At":              unixStr(now.Add(4 * time.Hour)),
				"X-Codex-Secondary-Window-Minutes":      "10080",
				"X-Codex-Secondary-Reset-At":            unixStr(now.Add(5 * 24 * time.Hour)),
				"X-Codex-Secondary-Reset-After-Seconds": "432000",
			},
		},
	}
	// Free account: primary 30d (43200m) resetting in 27 days, secondary disabled (window-minutes=0).
	codexFree := &Auth{
		ID:       "codex-free",
		Provider: "codex",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"X-Codex-Primary-Window-Minutes":        "43200",
				"X-Codex-Primary-Reset-At":              unixStr(now.Add(27 * 24 * time.Hour)),
				"X-Codex-Secondary-Window-Minutes":      "0",
				"X-Codex-Secondary-Reset-After-Seconds": "0",
			},
		},
	}
	// Another Plus account with Reset-After-Seconds only (no Reset-At), resetting in 2 days.
	codexSooner := &Auth{
		ID:       "codex-sooner",
		Provider: "codex",
		Quota: QuotaState{
			ObservedAt: now.Add(-10 * time.Minute),
			Signals: map[string]string{
				"X-Codex-Primary-Window-Minutes":        "300",
				"X-Codex-Primary-Reset-After-Seconds":   "10800",
				"X-Codex-Secondary-Window-Minutes":      "10080",
				"X-Codex-Secondary-Reset-After-Seconds": strconv.Itoa(int((48 * time.Hour).Seconds())),
			},
		},
	}

	picked, err := sel.Pick(context.Background(), "codex", "gpt-5.6", cliproxyexecutor.Options{}, []*Auth{codexFree, codexPlus, codexSooner})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "codex-sooner" {
		t.Fatalf("Pick() = %q, want codex-sooner (2d reset via reset-after-seconds)", picked.ID)
	}

	// Without codex-sooner, codex-plus (5d) beats codex-free (27d).
	picked, err = sel.Pick(context.Background(), "codex", "gpt-5.6", cliproxyexecutor.Options{}, []*Auth{codexFree, codexPlus})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "codex-plus" {
		t.Fatalf("Pick() = %q, want codex-plus (5d reset beats 27d free window)", picked.ID)
	}
}

func TestSoonestResetFirstSelector_BucketsProbeActiveExpiredAndAPIKey(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	unprobedOAuth := &Auth{
		ID:       "claude-unprobed",
		Provider: "claude",
	}
	activeSoon := &Auth{
		ID:                "claude-active-soon",
		Provider:          "claude",
		InferenceVerified: true,
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(24 * time.Hour)),
			},
		},
	}
	expiredWindow := &Auth{
		ID:                "claude-expired",
		Provider:          "claude",
		InferenceVerified: true,
		Quota: QuotaState{
			ObservedAt: now.Add(-2 * time.Hour),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(-time.Hour)),
			},
		},
	}
	apiKey := &Auth{
		ID:         "claude-apikey",
		Provider:   "claude",
		Attributes: map[string]string{"api_key": "sk-ant-test"},
	}

	// 1. Unprobed OAuth account is probed first so a fresh restart discovers all reset timers.
	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{apiKey, expiredWindow, activeSoon, unprobedOAuth})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-unprobed" {
		t.Fatalf("Pick() = %q, want claude-unprobed", picked.ID)
	}

	// 2. Once unprobed completes inference (even without headers), active upcoming reset wins over
	// both expired-reset accounts and API keys.
	unprobedOAuth.InferenceVerified = true
	picked, err = sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{apiKey, expiredWindow, activeSoon, unprobedOAuth})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-active-soon" {
		t.Fatalf("Pick() = %q, want claude-active-soon", picked.ID)
	}

	// 3. When activeSoon enters cooldown, falls back cleanly to remaining credentials deterministically.
	activeSoon.Quota.Exceeded = true
	activeSoon.Quota.NextRecoverAt = now.Add(time.Hour)
	activeSoon.Unavailable = true
	activeSoon.NextRetryAfter = now.Add(time.Hour)
	picked, err = sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{expiredWindow, activeSoon, apiKey})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-apikey" {
		t.Fatalf("Pick() = %q, want claude-apikey (deterministic fallback ID order)", picked.ID)
	}
}

func TestSoonestResetFirstSelector_PriorityAndSessionAffinityComposition(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	srf := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	highPriorityLater := &Auth{
		ID:         "claude-high",
		Provider:   "claude",
		Attributes: map[string]string{"priority": "10"},
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(120 * time.Hour)),
			},
		},
	}
	lowPrioritySoon := &Auth{
		ID:       "claude-low",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(6 * time.Hour)),
			},
		},
	}

	picked, err := srf.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{lowPrioritySoon, highPriorityLater})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-high" {
		t.Fatalf("Pick() = %q, want claude-high (priority tier takes precedence)", picked.ID)
	}

	// Under SessionAffinitySelector: session 1 binds to soonest-resetting account and stays pinned
	// even if another account later has a sooner reset, while session 2 gets the new soonest account.
	authA := &Auth{
		ID:       "claude-a",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(24 * time.Hour)),
			},
		},
	}
	authB := &Auth{
		ID:       "claude-b",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(96 * time.Hour)),
			},
		},
	}

	affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: srf,
		TTL:      time.Hour,
	})
	defer affinity.Stop()

	sess1Opts := cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": []string{"sess-1"}}}
	p1, err := affinity.Pick(context.Background(), "claude", "claude-opus-4-6", sess1Opts, []*Auth{authA, authB})
	if err != nil || p1.ID != "claude-a" {
		t.Fatalf("session 1 first pick = %v, %v; want claude-a", p1, err)
	}

	// Update authB to reset sooner than authA.
	authB.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Reset"] = unixStr(now.Add(12 * time.Hour))

	// Session 1 remains pinned to claude-a (prompt cache preserved).
	p1Again, err := affinity.Pick(context.Background(), "claude", "claude-opus-4-6", sess1Opts, []*Auth{authA, authB})
	if err != nil || p1Again.ID != "claude-a" {
		t.Fatalf("session 1 sticky pick = %v, %v; want claude-a", p1Again, err)
	}

	// Session 2 picks claude-b (now the soonest-resetting account).
	sess2Opts := cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": []string{"sess-2"}}}
	p2, err := affinity.Pick(context.Background(), "claude", "claude-opus-4-6", sess2Opts, []*Auth{authA, authB})
	if err != nil || p2.ID != "claude-b" {
		t.Fatalf("session 2 pick = %v, %v; want claude-b", p2, err)
	}
}

func TestAuthScheduler_SoonestResetFirstSingleCrossModelAndMixed(t *testing.T) {
	now := time.Now()
	reg := registry.GetGlobalRegistry()
	claudeModels := []*registry.ModelInfo{
		{ID: "claude-opus-4-6"},
		{ID: "claude-sonnet-4-6"},
		{ID: "shared-model"},
	}
	codexModels := []*registry.ModelInfo{
		{ID: "shared-model"},
	}
	reg.RegisterClient("srf-claude-a", "claude", claudeModels)
	reg.RegisterClient("srf-claude-b", "claude", claudeModels)
	reg.RegisterClient("srf-codex-c", "codex", codexModels)
	t.Cleanup(func() {
		reg.UnregisterClient("srf-claude-a")
		reg.UnregisterClient("srf-claude-b")
		reg.UnregisterClient("srf-codex-c")
	})

	sched := newAuthScheduler(&SoonestResetFirstSelector{})

	authA := &Auth{
		ID:                "srf-claude-a",
		Provider:          "claude",
		Status:            StatusActive,
		InferenceVerified: true,
		Generation:        1,
		UpdatedAt:         now,
		Quota: QuotaState{
			ObservedAt: now,
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(96 * time.Hour)),
			},
		},
	}
	authB := &Auth{
		ID:                "srf-claude-b",
		Provider:          "claude",
		Status:            StatusActive,
		InferenceVerified: true,
		Generation:        1,
		UpdatedAt:         now,
		Quota: QuotaState{
			ObservedAt: now,
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(24 * time.Hour)),
			},
		},
	}

	sched.rebuild([]*Auth{authA, authB})

	picked, err := sched.pickSingle(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, nil)
	if err != nil {
		t.Fatalf("pickSingle() error = %v", err)
	}
	if picked.ID != "srf-claude-b" {
		t.Fatalf("pickSingle() = %q, want srf-claude-b", picked.ID)
	}

	// Cross-model freshness: updating authA's quota on claude-sonnet-4-6 must immediately be seen
	// when picking on claude-opus-4-6 without requiring a full shard rebuild.
	authAUpdated := authA.Clone()
	authAUpdated.Generation = 2
	authAUpdated.UpdatedAt = now.Add(time.Second)
	authAUpdated.Quota.ObservedAt = now.Add(time.Second)
	authAUpdated.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Reset"] = unixStr(now.Add(6 * time.Hour))
	sched.upsertAuthResult(authAUpdated, []string{"claude-sonnet-4-6"}, false)

	picked, err = sched.pickSingle(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, nil)
	if err != nil {
		t.Fatalf("pickSingle() after cross-model update error = %v", err)
	}
	if picked.ID != "srf-claude-a" {
		t.Fatalf("pickSingle() after cross-model update = %q, want srf-claude-a", picked.ID)
	}

	// Mixed-provider selection picks the soonest-resetting account across providers.
	codexSoonest := &Auth{
		ID:                "srf-codex-c",
		Provider:          "codex",
		Status:            StatusActive,
		InferenceVerified: true,
		Generation:        1,
		UpdatedAt:         now,
		Quota: QuotaState{
			ObservedAt: now,
			Signals: map[string]string{
				"X-Codex-Secondary-Window-Minutes": "10080",
				"X-Codex-Secondary-Reset-At":       unixStr(now.Add(2 * time.Hour)),
			},
		},
	}
	sched.rebuild([]*Auth{authAUpdated, authB, codexSoonest})

	mixedPicked, mixedProvider, err := sched.pickMixed(context.Background(), []string{"claude", "codex"}, "shared-model", cliproxyexecutor.Options{}, nil)
	if err != nil {
		t.Fatalf("pickMixed() error = %v", err)
	}
	if mixedPicked.ID != "srf-codex-c" || mixedProvider != "codex" {
		t.Fatalf("pickMixed() = (%q, %q), want (srf-codex-c, codex)", mixedPicked.ID, mixedProvider)
	}
}
