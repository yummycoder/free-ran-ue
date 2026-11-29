package ue

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
	"time"
)

// Emulated Uu access to the handover target (experiment; the gNB side and the
// 3GPP background are in gnb/radioaccess.go). From the start of the execution
// the UE:
//  1. processes the RRCReconfiguration (T_processing),
//  2. fine-syncs on the next SSB of the target cell (T_delta) and
//     post-processes it (T_margin),
//  3. sends its contention-free preamble at the next PRACH occasion (T_IU);
//     TS 38.133's handover interruption time ends here,
//  4. gets the random access response (retrying at the next occasion after
//     ra-ResponseWindow if it does not come) and sends
//     RRCReconfigurationComplete (Msg3).
//
// A Rel-18 RACH-less handover skips 3 and 4 except Msg3. The SSB and PRACH
// occasions sit on the target's frame timing (cellPhaseMs against unix
// time), so the interruption varies with the command's arrival time like on
// a real cell.
type reconfWithSync struct {
	SsbPeriodMs      int     `json:"ssbPeriodMs"`
	PrachPeriodMs    int     `json:"prachPeriodMs"`
	PrachOffsetMs    int     `json:"prachOffsetMs"`
	CellPhaseMs      float64 `json:"cellPhaseMs"`
	ProcMs           int     `json:"procMs"`
	MarginMs         int     `json:"marginMs"`
	RarDelayMs       int     `json:"rarDelayMs"`
	RaRespWindowMs   int     `json:"raRespWindowMs"`
	Msg3DelayMs      int     `json:"msg3DelayMs"`
	RachFailProb     float64 `json:"rachFailProb"`
	PreambleTransMax int     `json:"preambleTransMax"`
	RachLess         bool    `json:"rachLess,omitempty"`
}

// radioAccessPlan: the instants of one emulated access, in unix ms.
type radioAccessPlan struct {
	Start, Synced, Prach, Done float64
	Attempts                   int
	Failed                     bool // preambleTransMax reached
}

// nextOccasion: the first phase + k*period >= t.
func nextOccasion(t float64, period int, phase float64) float64 {
	if period <= 0 {
		return t
	}
	p := float64(period)
	k := math.Ceil((t - phase) / p)
	return phase + k*p
}

// plan computes the access from start (unix ms); fail draws per preamble.
func (r reconfWithSync) plan(start float64, fail func() bool) radioAccessPlan {
	pl := radioAccessPlan{Start: start}
	t := start + float64(r.ProcMs)
	t = nextOccasion(t, r.SsbPeriodMs, r.CellPhaseMs) + float64(r.MarginMs)
	pl.Synced = t
	if r.RachLess {
		pl.Prach = t
		pl.Done = t + float64(r.Msg3DelayMs)
		return pl
	}
	max := r.PreambleTransMax
	if max <= 0 {
		max = 1
	}
	for pl.Attempts = 1; ; pl.Attempts++ {
		tp := nextOccasion(t, r.PrachPeriodMs, r.CellPhaseMs+float64(r.PrachOffsetMs))
		if pl.Attempts == 1 {
			pl.Prach = tp
		}
		if !fail() {
			pl.Done = tp + float64(r.RarDelayMs) + float64(r.Msg3DelayMs)
			return pl
		}
		// no RAR within ra-ResponseWindow: next occasion after the window
		t = tp + float64(r.RaRespWindowMs)
		if pl.Attempts >= max {
			pl.Failed = true
			pl.Done = t
			return pl
		}
	}
}

func (pl radioAccessPlan) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "interruption %.1f ms (to first PRACH %.1f ms; sync %.1f ms), %d preamble(s)",
		pl.Done-pl.Start, pl.Prach-pl.Start, pl.Synced-pl.Start, pl.Attempts)
	if pl.Failed {
		b.WriteString(", random access problem (preambleTransMax)")
	}
	return b.String()
}

func unixMs(t time.Time) float64 { return float64(t.UnixNano()) / 1e6 }

// emulateRadioAccess blocks until the emulated access to the target is
// complete, counted from start (the beginning of the execution).
func (u *Ue) emulateRadioAccess(r reconfWithSync, start time.Time) radioAccessPlan {
	pl := r.plan(unixMs(start), func() bool { return r.RachFailProb > 0 && rand.Float64() < r.RachFailProb })
	if d := time.Until(time.Unix(0, int64(pl.Done*1e6))); d > 0 {
		time.Sleep(d)
	}
	u.RanLog.Infof("Emulated radio access to the target: %s", pl)
	return pl
}
