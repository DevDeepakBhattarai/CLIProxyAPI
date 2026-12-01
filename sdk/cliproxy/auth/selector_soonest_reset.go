package auth

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// SoonestResetFirstSelector selects the available credential whose active quota window
// resets soonest, maximizing utilization of expiring rolling subscription quotas before
// they reset.
//
// Within the highest available priority tier, candidates are ordered into three buckets:
//  1. Unprobed quota-observable subscription credentials that have never been observed
//     or completed inference in this process, so a newly started proxy discovers every
//     account's real reset window before locking onto one credential.
//  2. Credentials with an active future quota reset timestamp, ordered by earliest
//     long-horizon reset (e.g. 7-day / 30-day window), then earliest short-horizon reset
//     (e.g. 5-hour window), then deterministic credential ID.
//  3. Remaining credentials (previously observed accounts whose window already reset and
//     has not yet started ticking, API keys without rolling quota windows, or providers
//     without quota reset headers), ordered deterministically by ID (fill-first).
type SoonestResetFirstSelector struct {
	now func() time.Time
}

// UnwrapSoonestResetFirstSelector extracts the underlying *SoonestResetFirstSelector
// from a bare selector or a SessionAffinitySelector wrapper.
func UnwrapSoonestResetFirstSelector(selector Selector) *SoonestResetFirstSelector {
	if srf, ok := selector.(*SoonestResetFirstSelector); ok {
		return srf
	}
	if affinity, ok := selector.(*SessionAffinitySelector); ok && affinity != nil {
		if srf, okFallback := affinity.fallback.(*SoonestResetFirstSelector); okFallback {
			return srf
		}
	}
	return nil
}

type soonestResetRouteModelKey struct{}

func withSoonestResetRouteModel(ctx context.Context, selector Selector, routeModel string) context.Context {
	if UnwrapSoonestResetFirstSelector(selector) == nil || strings.TrimSpace(routeModel) == "" {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, soonestResetRouteModelKey{}, routeModel)
}

func soonestResetRouteModel(ctx context.Context, fallbackModel string) string {
	if ctx != nil {
		if routeModel, ok := ctx.Value(soonestResetRouteModelKey{}).(string); ok && strings.TrimSpace(routeModel) != "" {
			return routeModel
		}
	}
	return fallbackModel
}

func (s *SoonestResetFirstSelector) currentTime() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Pick selects the available credential whose active quota window resets soonest.
func (s *SoonestResetFirstSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	if isAntigravityPromptCacheKeepalive(provider, auths, opts) {
		return nil, unboundKeepaliveError()
	}
	now := s.currentTime()
	available, err := getSelectorAvailableAuths(ctx, auths, provider, model, now)
	if err != nil {
		return nil, err
	}
	available = preferCodexWebsocketAuths(ctx, provider, available)
	routeModel := soonestResetRouteModel(ctx, model)
	return pickSoonestResetAuth(available, provider, routeModel, now), nil
}

type soonestResetBucket int

const (
	soonestResetBucketNeedsProbe   soonestResetBucket = 0
	soonestResetBucketActiveWindow soonestResetBucket = 1
	soonestResetBucketFallback     soonestResetBucket = 2
)

type soonestResetRank struct {
	bucket           soonestResetBucket
	primaryResetAt   time.Time
	secondaryResetAt time.Time
	authID           string
}

func (a soonestResetRank) less(b soonestResetRank) bool {
	if a.bucket != b.bucket {
		return a.bucket < b.bucket
	}
	if a.bucket == soonestResetBucketActiveWindow {
		if !a.primaryResetAt.Equal(b.primaryResetAt) {
			return a.primaryResetAt.Before(b.primaryResetAt)
		}
		aHasSecondary := !a.secondaryResetAt.IsZero()
		bHasSecondary := !b.secondaryResetAt.IsZero()
		if aHasSecondary != bHasSecondary {
			return aHasSecondary
		}
		if aHasSecondary && !a.secondaryResetAt.Equal(b.secondaryResetAt) {
			return a.secondaryResetAt.Before(b.secondaryResetAt)
		}
	}
	return a.authID < b.authID
}

func pickSoonestResetAuth(available []*Auth, provider, model string, now time.Time) *Auth {
	if len(available) == 0 {
		return nil
	}
	best := available[0]
	bestRank := authSoonestResetRank(best, provider, model, now)
	for i := 1; i < len(available); i++ {
		candidate := available[i]
		rank := authSoonestResetRank(candidate, provider, model, now)
		if rank.less(bestRank) {
			best = candidate
			bestRank = rank
		}
	}
	return best
}

func authSoonestResetRank(auth *Auth, provider, model string, now time.Time) soonestResetRank {
	if auth == nil {
		return soonestResetRank{bucket: soonestResetBucketFallback}
	}
	effectiveProvider := strings.ToLower(strings.TrimSpace(auth.Provider))
	if effectiveProvider == "" || effectiveProvider == "mixed" {
		effectiveProvider = strings.ToLower(strings.TrimSpace(provider))
	}

	primaryQuota, secondaryQuota, hasObservation := freshestQuotaStatesForAuth(auth, model)
	primaryReset, secondaryReset := extractQuotaResetTimes(effectiveProvider, model, primaryQuota, now)
	if primaryReset.IsZero() && secondaryQuota != nil {
		primaryReset, secondaryReset = extractQuotaResetTimes(effectiveProvider, model, *secondaryQuota, now)
	} else if secondaryReset.IsZero() && secondaryQuota != nil {
		_, fallbackSecondary := extractQuotaResetTimes(effectiveProvider, model, *secondaryQuota, now)
		if !fallbackSecondary.IsZero() {
			secondaryReset = fallbackSecondary
		}
	}

	if primaryReset.After(now) {
		return soonestResetRank{
			bucket:           soonestResetBucketActiveWindow,
			primaryResetAt:   primaryReset,
			secondaryResetAt: secondaryReset,
			authID:           auth.ID,
		}
	}

	if !hasObservation && !auth.InferenceVerified && !isAPIKeyAuth(auth) && ProviderSupportsQuotaObservation(effectiveProvider) {
		return soonestResetRank{
			bucket: soonestResetBucketNeedsProbe,
			authID: auth.ID,
		}
	}

	return soonestResetRank{
		bucket: soonestResetBucketFallback,
		authID: auth.ID,
	}
}

func freshestQuotaStatesForAuth(auth *Auth, model string) (primary QuotaState, fallback *QuotaState, hasObservation bool) {
	if auth == nil {
		return QuotaState{}, nil, false
	}
	authHasObs := !auth.Quota.ObservedAt.IsZero() || len(auth.Quota.Signals) > 0
	var modelQuota *QuotaState
	if state := lookupModelStateForQuota(auth, model); state != nil {
		if !state.Quota.ObservedAt.IsZero() || len(state.Quota.Signals) > 0 {
			q := state.Quota
			modelQuota = &q
		}
	}
	hasObservation = authHasObs || modelQuota != nil
	if modelQuota != nil {
		if !authHasObs || modelQuota.ObservedAt.After(auth.Quota.ObservedAt) {
			if authHasObs {
				authQ := auth.Quota
				return *modelQuota, &authQ, true
			}
			return *modelQuota, nil, true
		}
		return auth.Quota, modelQuota, true
	}
	return auth.Quota, nil, hasObservation
}

func lookupModelStateForQuota(auth *Auth, model string) *ModelState {
	if auth == nil || len(auth.ModelStates) == 0 {
		return nil
	}
	trimmed := strings.TrimSpace(model)
	if trimmed == "" {
		return nil
	}
	if state := auth.ModelStates[trimmed]; state != nil {
		return state
	}
	canonical := canonicalModelLookupKey(trimmed)
	if canonical == "" {
		return nil
	}
	if state := auth.ModelStates[canonical]; state != nil {
		return state
	}
	for key, state := range auth.ModelStates {
		if state != nil && canonicalModelLookupKey(key) == canonical {
			return state
		}
	}
	return nil
}

func extractQuotaResetTimes(provider, model string, quota QuotaState, now time.Time) (primaryReset, secondaryReset time.Time) {
	if len(quota.Signals) == 0 {
		return time.Time{}, time.Time{}
	}
	lowerSignals := make(map[string]string, len(quota.Signals))
	hasClaude := provider == "claude"
	hasCodex := provider == "codex"
	hasDevin := provider == "devin"
	for key, val := range quota.Signals {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		trimmedVal := strings.TrimSpace(val)
		if lowerKey == "" || trimmedVal == "" {
			continue
		}
		lowerSignals[lowerKey] = trimmedVal
		switch {
		case strings.HasPrefix(lowerKey, "anthropic-ratelimit-unified-"):
			hasClaude = true
		case strings.HasPrefix(lowerKey, "x-codex-"):
			hasCodex = true
		case lowerKey == "weekly_quota_reset_at" || lowerKey == "daily_quota_reset_at":
			hasDevin = true
		}
	}
	if len(lowerSignals) == 0 {
		return time.Time{}, time.Time{}
	}

	if hasClaude {
		if p, s := extractClaudeQuotaResets(lowerSignals, model, now); !p.IsZero() {
			return p, s
		}
	}
	if hasCodex {
		if p, s := extractCodexQuotaResets(lowerSignals, quota.ObservedAt, now); !p.IsZero() {
			return p, s
		}
	}
	if hasDevin {
		if p, s := extractDevinQuotaResets(lowerSignals, now); !p.IsZero() {
			return p, s
		}
	}
	return extractGenericQuotaResets(lowerSignals, now)
}

func extractClaudeQuotaResets(signals map[string]string, model string, now time.Time) (primaryReset, secondaryReset time.Time) {
	var longReset time.Time
	var shortReset time.Time

	if t, ok := parseQuotaResetTimestamp(signals["anthropic-ratelimit-unified-7d-reset"]); ok && t.After(now) {
		longReset = t
	}

	// Include model-specific 7d_* windows (e.g. 7d_sonnet, 7d_opus) when relevant
	// to the requested model (or as a fallback when generic 7d-reset is absent).
	modelLower := strings.ToLower(strings.TrimSpace(model))
	var fallbackScoped7d time.Time
	for key, raw := range signals {
		rest, hasPrefix := strings.CutPrefix(key, "anthropic-ratelimit-unified-7d_")
		if !hasPrefix {
			continue
		}
		suffix, hasSuffix := strings.CutSuffix(rest, "-reset")
		if !hasSuffix || suffix == "" {
			continue
		}
		// Skip rejected model-only overage/sub-buckets so we don't rank by a rejected side-bucket.
		if strings.EqualFold(signals["anthropic-ratelimit-unified-7d_"+suffix+"-status"], "rejected") {
			continue
		}
		t, ok := parseQuotaResetTimestamp(raw)
		if !ok || !t.After(now) {
			continue
		}
		if modelLower != "" && strings.Contains(modelLower, suffix) {
			if longReset.IsZero() || t.Before(longReset) {
				longReset = t
			}
		} else if fallbackScoped7d.IsZero() || t.Before(fallbackScoped7d) {
			fallbackScoped7d = t
		}
	}
	if longReset.IsZero() && !fallbackScoped7d.IsZero() {
		longReset = fallbackScoped7d
	}

	if t, ok := parseQuotaResetTimestamp(signals["anthropic-ratelimit-unified-5h-reset"]); ok && t.After(now) {
		shortReset = t
	}

	if longReset.IsZero() && shortReset.IsZero() {
		if t, ok := parseQuotaResetTimestamp(signals["anthropic-ratelimit-unified-reset"]); ok && t.After(now) {
			claim := strings.ToLower(strings.TrimSpace(signals["anthropic-ratelimit-unified-representative-claim"]))
			if strings.HasPrefix(claim, "five_hour") || strings.HasPrefix(claim, "5h") {
				shortReset = t
			} else {
				longReset = t
			}
		}
	}

	if !longReset.IsZero() {
		return longReset, shortReset
	}
	return shortReset, time.Time{}
}

type codexResetWindow struct {
	windowMinutes int64
	resetAt       time.Time
}

func extractCodexQuotaResets(signals map[string]string, observedAt, now time.Time) (primaryReset, secondaryReset time.Time) {
	windows := make([]codexResetWindow, 0, 2)
	for _, prefix := range []string{"x-codex-primary-", "x-codex-secondary-"} {
		windowMinutes := int64(0)
		hasWindowMinutes := false
		if rawMinutes, ok := signals[prefix+"window-minutes"]; ok {
			if parsed, err := strconv.ParseInt(rawMinutes, 10, 64); err == nil {
				windowMinutes = parsed
				hasWindowMinutes = true
			}
		}
		// Codex emits window-minutes=0 for unused/inactive slots (e.g. secondary on Free plans).
		if hasWindowMinutes && windowMinutes <= 0 {
			continue
		}
		resetAt, ok := parseQuotaResetTimestamp(signals[prefix+"reset-at"])
		if !ok {
			resetAt, ok = parseQuotaResetAfterSeconds(signals[prefix+"reset-after-seconds"], observedAt)
		}
		if !ok || !resetAt.After(now) {
			continue
		}
		// If window-minutes wasn't reported, default secondary to a longer horizon than primary.
		if !hasWindowMinutes {
			if prefix == "x-codex-secondary-" {
				windowMinutes = 10080
			} else {
				windowMinutes = 300
			}
		}
		windows = append(windows, codexResetWindow{
			windowMinutes: windowMinutes,
			resetAt:       resetAt,
		})
	}
	if len(windows) == 0 {
		return time.Time{}, time.Time{}
	}

	// Primary is the longest-duration active window (e.g. 7-day 10080m or 30-day 43200m),
	// so we never let a short 5-hour window override a weekly reset that expires sooner.
	longIdx := 0
	for i := 1; i < len(windows); i++ {
		if windows[i].windowMinutes > windows[longIdx].windowMinutes ||
			(windows[i].windowMinutes == windows[longIdx].windowMinutes && windows[i].resetAt.Before(windows[longIdx].resetAt)) {
			longIdx = i
		}
	}
	primaryReset = windows[longIdx].resetAt

	for i, w := range windows {
		if i == longIdx {
			continue
		}
		if secondaryReset.IsZero() || w.resetAt.Before(secondaryReset) {
			secondaryReset = w.resetAt
		}
	}
	return primaryReset, secondaryReset
}

func extractDevinQuotaResets(signals map[string]string, now time.Time) (primaryReset, secondaryReset time.Time) {
	var longReset time.Time
	var shortReset time.Time
	if t, ok := parseQuotaResetTimestamp(signals["weekly_quota_reset_at"]); ok && t.After(now) {
		longReset = t
	} else if t, ok := parseQuotaResetTimestamp(signals["plan_end"]); ok && t.After(now) {
		longReset = t
	}
	if t, ok := parseQuotaResetTimestamp(signals["daily_quota_reset_at"]); ok && t.After(now) {
		shortReset = t
	}
	if !longReset.IsZero() {
		return longReset, shortReset
	}
	return shortReset, time.Time{}
}

func extractGenericQuotaResets(signals map[string]string, now time.Time) (primaryReset, secondaryReset time.Time) {
	for _, key := range []string{"weekly_reset_at", "reset_at", "reset_time"} {
		if t, ok := parseQuotaResetTimestamp(signals[key]); ok && t.After(now) {
			primaryReset = t
			break
		}
	}
	if t, ok := parseQuotaResetTimestamp(signals["daily_reset_at"]); ok && t.After(now) {
		if primaryReset.IsZero() {
			primaryReset = t
		} else {
			secondaryReset = t
		}
	}
	return primaryReset, secondaryReset
}

func parseQuotaResetTimestamp(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if unixVal, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if unixVal <= 0 {
			return time.Time{}, false
		}
		if unixVal >= 1_000_000_000_000 {
			return time.UnixMilli(unixVal), true
		}
		return time.Unix(unixVal, 0), true
	}
	if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return parsed, true
	}
	if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
		return parsed, true
	}
	return time.Time{}, false
}

func parseQuotaResetAfterSeconds(raw string, observedAt time.Time) (time.Time, bool) {
	if observedAt.IsZero() {
		return time.Time{}, false
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	secs, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(secs) || math.IsInf(secs, 0) || secs <= 0 {
		return time.Time{}, false
	}
	return observedAt.Add(time.Duration(secs * float64(time.Second))), true
}
