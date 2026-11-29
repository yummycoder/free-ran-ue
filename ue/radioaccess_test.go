package ue

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestNextOccasion(t *testing.T) {
	cases := []struct{ t, phase, want float64 }{
		{100, 0, 100}, {100.5, 0, 110}, {101, 3, 103}, {104, 3, 113}, {-1, 3, 3},
	}
	for _, c := range cases {
		if got := nextOccasion(c.t, 10, c.phase); !near(got, c.want) {
			t.Errorf("nextOccasion(%v,10,%v) = %v, want %v", c.t, c.phase, got, c.want)
		}
	}
	if got := nextOccasion(7, 0, 0); got != 7 {
		t.Errorf("period 0: %v", got)
	}
}

func TestPlanCfra(t *testing.T) {
	r := reconfWithSync{SsbPeriodMs: 20, PrachPeriodMs: 10, CellPhaseMs: 5, ProcMs: 10, MarginMs: 2,
		RarDelayMs: 4, RaRespWindowMs: 10, Msg3DelayMs: 2, PreambleTransMax: 10}
	// start 1000: proc -> 1010; next SSB at 1005+20k >= 1010 -> 1025; +2 -> 1027;
	// next PRACH 1005+10k >= 1027 -> 1035 (offset 0); RAR +4, Msg3 +2 -> 1041
	pl := r.plan(1000, func() bool { return false })
	if !near(pl.Synced, 1027) || !near(pl.Prach, 1035) || !near(pl.Done, 1041) || pl.Attempts != 1 || pl.Failed {
		t.Fatalf("plan = %+v", pl)
	}
	// two misses: 1035 -> window -> 1045 -> 1045 occasion, miss -> 1055 -> 1055 ok -> 1061
	n := 0
	pl = r.plan(1000, func() bool { n++; return n <= 2 })
	if pl.Attempts != 3 || !near(pl.Prach, 1035) || !near(pl.Done, 1061) || pl.Failed {
		t.Fatalf("retry plan = %+v", pl)
	}
	r.PreambleTransMax = 2
	pl = r.plan(1000, func() bool { return true })
	if !pl.Failed || pl.Attempts != 2 || !near(pl.Done, 1055) {
		t.Fatalf("failed plan = %+v", pl)
	}
}

func TestPlanRachLess(t *testing.T) {
	r := reconfWithSync{SsbPeriodMs: 20, PrachPeriodMs: 10, ProcMs: 10, MarginMs: 2, Msg3DelayMs: 1, RachLess: true}
	pl := r.plan(1000, func() bool { t.Fatal("no preamble in RACH-less"); return false })
	// proc 1010 -> SSB 1020 -> +2 1022 -> Msg3 +1 -> 1023
	if !near(pl.Done, 1023) || pl.Attempts != 0 {
		t.Fatalf("plan = %+v", pl)
	}
}

// The interruption varies with the arrival phase, within the analytic bounds.
func TestPlanRange(t *testing.T) {
	r := reconfWithSync{SsbPeriodMs: 20, PrachPeriodMs: 10, ProcMs: 10, MarginMs: 2, RarDelayMs: 4, Msg3DelayMs: 2,
		PreambleTransMax: 1}
	lo, hi := math.Inf(1), math.Inf(-1)
	for s := 0.0; s < 40; s += 0.25 {
		pl := r.plan(1000+s, func() bool { return false })
		d := pl.Done - pl.Start
		lo, hi = math.Min(lo, d), math.Max(hi, d)
	}
	// min: proc 10 + 0 SSB wait + 2 + up to 8 PRACH wait (occasions on the SSB grid) + 6
	if lo < 18-1e-9 || hi > 10+20+2+10+6+1e-9 || hi-lo < 10 {
		t.Fatalf("range [%v, %v]", lo, hi)
	}
	// PRACH in subframe 9: after the SSB (+2) the wait is 7 ms -> [25, 45]
	r.PrachOffsetMs = 9
	lo, hi = math.Inf(1), math.Inf(-1)
	for s := 0.0; s < 40; s += 0.25 {
		pl := r.plan(1000+s, func() bool { return false })
		d := pl.Done - pl.Start
		lo, hi = math.Min(lo, d), math.Max(hi, d)
	}
	if !near(lo, 25.25) && lo < 25-1e-9 || hi > 45+1e-9 {
		t.Fatalf("range [%v, %v]", lo, hi)
	}
}
