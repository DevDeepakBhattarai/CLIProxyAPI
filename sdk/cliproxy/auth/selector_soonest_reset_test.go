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

func TestSoonestResetFirstSelector_Claude5hAlwaysTakesPrecedenceOverWeekly(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	// Account A has only a 7d weekly reset (sooner weekly expiry, no 5h limit).
	// Account B has an active 5h limit (and a later 7d weekly reset).
	// Account B MUST win because the 5-hour limit always takes precedence over weekly.
	authWeeklyOnly := &Auth{
		ID:       "claude-weekly-only",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-7d-Reset":             unixStr(now.Add(2 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d-Status":            "allowed_warning",
				"Anthropic-Ratelimit-Unified-Representative-Claim": "seven_day",
				"Anthropic-Ratelimit-Unified-Reset":                unixStr(now.Add(2 * time.Hour)),
			},
		},
	}
	authWith5h := &Auth{
		ID:       "claude-with-5h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset":             unixStr(now.Add(4 * time.Hour)),
				"Anthropic-Ratelimit-Unified-5h-Status":            "allowed",
				"Anthropic-Ratelimit-Unified-7d-Reset":             unixStr(now.Add(144 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d-Status":            "allowed",
				"Anthropic-Ratelimit-Unified-Representative-Claim": "five_hour",
				"Anthropic-Ratelimit-Unified-Reset":                unixStr(now.Add(4 * time.Hour)),
			},
		},
	}

	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{authWeeklyOnly, authWith5h})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-with-5h" {
		t.Fatalf("Pick() = %q, want claude-with-5h (5h limit always takes precedence over weekly-only)", picked.ID)
	}

	// Among two accounts that both have 5h limits, soonest 5h reset beats sooner weekly reset.
	auth5hSoonWeeklyLater := &Auth{
		ID:       "claude-5h-soon",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(time.Hour)),
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(140 * time.Hour)),
			},
		},
	}
	auth5hLaterWeeklySoon := &Auth{
		ID:       "claude-5h-later",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(3 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(12 * time.Hour)),
			},
		},
	}

	picked, err = sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{auth5hLaterWeeklySoon, auth5hSoonWeeklyLater})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-5h-soon" {
		t.Fatalf("Pick() = %q, want claude-5h-soon (soonest 5h reset takes precedence over weekly)", picked.ID)
	}
}

func TestSoonestResetFirstSelector_ClaudeWeeklyFallbackAndModelScoped7dTieBreak(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	shared5h := now.Add(2 * time.Hour)
	authA := &Auth{
		ID:       "claude-a",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(shared5h),
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(96 * time.Hour)),
			},
		},
	}
	authB := &Auth{
		ID:       "claude-b",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset":        unixStr(shared5h),
				"Anthropic-Ratelimit-Unified-7d-Reset":        unixStr(now.Add(96 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d_sonnet-Reset": unixStr(now.Add(24 * time.Hour)),
			},
		},
	}

	// Exact 5h tie on sonnet -> tie-breaks to sooner 7d_sonnet reset (claude-b).
	pickedSonnet, err := sel.Pick(context.Background(), "claude", "claude-sonnet-4-6", cliproxyexecutor.Options{}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick(sonnet) error = %v", err)
	}
	if pickedSonnet.ID != "claude-b" {
		t.Fatalf("Pick(sonnet) = %q, want claude-b (sooner 7d_sonnet tie-break)", pickedSonnet.ID)
	}

	// When neither account has an active 5h reset, falls back to soonest 7d weekly reset.
	delete(authA.Quota.Signals, "Anthropic-Ratelimit-Unified-5h-Reset")
	delete(authB.Quota.Signals, "Anthropic-Ratelimit-Unified-5h-Reset")
	authA.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Reset"] = unixStr(now.Add(48 * time.Hour))
	pickedWeekly, err := sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{authB, authA})
	if err != nil {
		t.Fatalf("Pick(opus weekly fallback) error = %v", err)
	}
	if pickedWeekly.ID != "claude-a" {
		t.Fatalf("Pick(opus weekly fallback) = %q, want claude-a (sooner 7d reset)", pickedWeekly.ID)
	}
}

func TestSoonestResetFirstSelector_Codex5hWindowTakesPrecedenceOverWeeklyAndMonthly(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	// Plus account: primary 5h (300m) resetting in 4h + secondary 7d (10080m) resetting in 5d.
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
	// Another Plus account with a sooner 5h window via Reset-After-Seconds (2h), even though its weekly is later (6d).
	codex5hSooner := &Auth{
		ID:       "codex-5h-sooner",
		Provider: "codex",
		Quota: QuotaState{
			ObservedAt: now.Add(-10 * time.Minute),
			Signals: map[string]string{
				"X-Codex-Primary-Window-Minutes":        "300",
				"X-Codex-Primary-Reset-After-Seconds":   strconv.Itoa(int((2 * time.Hour).Seconds())),
				"X-Codex-Secondary-Window-Minutes":      "10080",
				"X-Codex-Secondary-Reset-After-Seconds": strconv.Itoa(int((6 * 24 * time.Hour).Seconds())),
			},
		},
	}

	picked, err := sel.Pick(context.Background(), "codex", "gpt-5.6", cliproxyexecutor.Options{}, []*Auth{codexFree, codexPlus, codex5hSooner})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "codex-5h-sooner" {
		t.Fatalf("Pick() = %q, want codex-5h-sooner (soonest 5h window beats later 5h and 30d free)", picked.ID)
	}

	// Plus (5h window) always beats Free (30d window).
	picked, err = sel.Pick(context.Background(), "codex", "gpt-5.6", cliproxyexecutor.Options{}, []*Auth{codexFree, codexPlus})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "codex-plus" {
		t.Fatalf("Pick() = %q, want codex-plus (5h window beats 30d free)", picked.ID)
	}

	// Even if a weekly-only account resets in 1h, a 5h account still takes priority over weekly-only.
	codexWeeklyOnly := &Auth{
		ID:       "codex-weekly-only",
		Provider: "codex",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"X-Codex-Primary-Window-Minutes": "10080",
				"X-Codex-Primary-Reset-At":       unixStr(now.Add(time.Hour)),
			},
		},
	}
	picked, err = sel.Pick(context.Background(), "codex", "gpt-5.6", cliproxyexecutor.Options{}, []*Auth{codexWeeklyOnly, codexPlus})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "codex-plus" {
		t.Fatalf("Pick() = %q, want codex-plus (5h account takes precedence over weekly-only)", picked.ID)
	}
}

func TestSoonestResetFirstSelector_BucketsProbeShortLongExpiredAndAPIKey(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sel := &SoonestResetFirstSelector{now: func() time.Time { return now }}

	unprobedOAuth := &Auth{
		ID:       "claude-unprobed",
		Provider: "claude",
	}
	active5h := &Auth{
		ID:                "claude-active-5h",
		Provider:          "claude",
		InferenceVerified: true,
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(3 * time.Hour)),
			},
		},
	}
	activeWeekly := &Auth{
		ID:                "claude-active-weekly",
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
	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{apiKey, expiredWindow, activeWeekly, active5h, unprobedOAuth})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-unprobed" {
		t.Fatalf("Pick() = %q, want claude-unprobed", picked.ID)
	}

	// 2. Once unprobed completes inference (even without headers), active 5h wins over weekly, expired, and API key.
	unprobedOAuth.InferenceVerified = true
	picked, err = sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{apiKey, expiredWindow, activeWeekly, active5h, unprobedOAuth})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-active-5h" {
		t.Fatalf("Pick() = %q, want claude-active-5h", picked.ID)
	}

	// 3. When active5h enters cooldown, falls back to activeWeekly.
	active5h.Quota.Exceeded = true
	active5h.Quota.NextRecoverAt = now.Add(time.Hour)
	active5h.Unavailable = true
	active5h.NextRetryAfter = now.Add(time.Hour)
	picked, err = sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{apiKey, expiredWindow, activeWeekly, active5h})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-active-weekly" {
		t.Fatalf("Pick() = %q, want claude-active-weekly", picked.ID)
	}

	// 4. When activeWeekly also enters cooldown, falls back cleanly to remaining credentials deterministically.
	activeWeekly.Quota.Exceeded = true
	activeWeekly.Quota.NextRecoverAt = now.Add(time.Hour)
	activeWeekly.Unavailable = true
	activeWeekly.NextRetryAfter = now.Add(time.Hour)
	picked, err = sel.Pick(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, []*Auth{expiredWindow, activeWeekly, active5h, apiKey})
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
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(2 * time.Hour)),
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

	// Under SessionAffinitySelector: session 1 binds to soonest-resetting 5h account and stays pinned
	// even if another account later has a sooner 5h reset, while session 2 gets the new soonest account.
	authA := &Auth{
		ID:       "claude-a",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(2 * time.Hour)),
			},
		},
	}
	authB := &Auth{
		ID:       "claude-b",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-time.Minute),
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(4 * time.Hour)),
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
	authB.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Reset"] = unixStr(now.Add(time.Hour))

	// Session 1 remains pinned to claude-a (prompt cache preserved).
	p1Again, err := affinity.Pick(context.Background(), "claude", "claude-opus-4-6", sess1Opts, []*Auth{authA, authB})
	if err != nil || p1Again.ID != "claude-a" {
		t.Fatalf("session 1 sticky pick = %v, %v; want claude-a", p1Again, err)
	}

	// Session 2 picks claude-b (now the soonest-resetting 5h account).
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
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(24 * time.Hour)),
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
				"Anthropic-Ratelimit-Unified-5h-Reset": unixStr(now.Add(4 * time.Hour)),
				"Anthropic-Ratelimit-Unified-7d-Reset": unixStr(now.Add(96 * time.Hour)),
			},
		},
	}

	sched.rebuild([]*Auth{authA, authB})

	picked, err := sched.pickSingle(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, nil)
	if err != nil {
		t.Fatalf("pickSingle() error = %v", err)
	}
	if picked.ID != "srf-claude-b" {
		t.Fatalf("pickSingle() = %q, want srf-claude-b (5h limit takes precedence)", picked.ID)
	}

	// Cross-model freshness: updating authA with a sooner 5h reset on claude-sonnet-4-6 must
	// immediately be seen when picking on claude-opus-4-6 without requiring a full shard rebuild.
	authAUpdated := authA.Clone()
	authAUpdated.Generation = 2
	authAUpdated.UpdatedAt = now.Add(time.Second)
	authAUpdated.Quota.ObservedAt = now.Add(time.Second)
	authAUpdated.Quota.Signals["Anthropic-Ratelimit-Unified-5h-Reset"] = unixStr(now.Add(2 * time.Hour))
	sched.upsertAuthResult(authAUpdated, []string{"claude-sonnet-4-6"}, false)

	picked, err = sched.pickSingle(context.Background(), "claude", "claude-opus-4-6", cliproxyexecutor.Options{}, nil)
	if err != nil {
		t.Fatalf("pickSingle() after cross-model update error = %v", err)
	}
	if picked.ID != "srf-claude-a" {
		t.Fatalf("pickSingle() after cross-model update = %q, want srf-claude-a", picked.ID)
	}

	// Mixed-provider selection picks the soonest-resetting 5h account across providers.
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
				"X-Codex-Primary-Window-Minutes":   "300",
				"X-Codex-Primary-Reset-At":         unixStr(now.Add(time.Hour)),
				"X-Codex-Secondary-Window-Minutes": "10080",
				"X-Codex-Secondary-Reset-At":       unixStr(now.Add(120 * time.Hour)),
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
