package management

import "testing"

func TestNormalizeRoutingStrategy_SoonestResetFirst(t *testing.T) {
	for _, input := range []string{
		"soonest-reset-first",
		"soonestresetfirst",
		"soonest-reset",
		"soonestreset",
		"srf",
		"reset-first",
		"  SOONEST-RESET-FIRST  ",
	} {
		got, ok := normalizeRoutingStrategy(input)
		if !ok || got != "soonest-reset-first" {
			t.Fatalf("normalizeRoutingStrategy(%q) = %q, %v; want soonest-reset-first, true", input, got, ok)
		}
	}
}
