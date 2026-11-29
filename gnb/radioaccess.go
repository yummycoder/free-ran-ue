package gnb

import (
	"fmt"
	"hash/fnv"
)

// Target-cell access parameters for the emulated Uu part of a handover
// (experiment). In NR the handover command is an RRCReconfiguration with
// reconfigurationWithSync (TS 38.331): the target cell's SSB timing
// (ssb-periodicityServingCell), its RACH configuration (rach-ConfigDedicated:
// a contention-free preamble and the PRACH occasions of
// prach-ConfigurationIndex) and, for a Rel-18 RACH-less handover, a
// preconfigured uplink grant. The UE's interruption is then not a constant:
// per TS 38.133 it is T_processing + T_delta (fine sync on the target SSB)
// + T_margin + T_IU (wait for the first PRACH occasion), followed by the
// random access exchange. ue/radioaccess.go waits for those occasions on the
// target cell's own frame timing, so the interruption depends on when the
// command arrives relative to the target's SSB and PRACH timing.
//
// The emulator has no radio, so the source fills this from the handover
// request (it stands for the target's configuration, which in 3GPP the
// target builds and the source relays transparently); the per-cell frame
// phase comes from the target's identity, so each target cell has its own
// fixed timing.
type ueReconfWithSync struct {
	// SsbPeriodMs: ssb-periodicityServingCell of the target (5..160 ms).
	SsbPeriodMs int `json:"ssbPeriodMs"`
	// PrachPeriodMs: PRACH occasion period of the target's
	// prach-ConfigurationIndex (10..160 ms).
	PrachPeriodMs int `json:"prachPeriodMs"`
	// PrachOffsetMs: position of the PRACH occasions in the frame (the
	// subframe of prach-ConfigurationIndex; 9 for the common FR1 indices).
	PrachOffsetMs *int `json:"prachOffsetMs,omitempty"`
	// CellPhaseMs: the target cell's frame timing against unix time (set by
	// the source per target cell when absent).
	CellPhaseMs *float64 `json:"cellPhaseMs,omitempty"`
	// ProcMs: T_processing, UE RRC processing of the command (38.133: <= 20).
	ProcMs int `json:"procMs"`
	// MarginMs: T_margin, SSB post-processing (38.133: <= 2).
	MarginMs int `json:"marginMs"`
	// RarDelayMs: Msg1 -> random access response.
	RarDelayMs int `json:"rarDelayMs"`
	// RaRespWindowMs: ra-ResponseWindow; a preamble without a response is
	// retried at the next PRACH occasion after it.
	RaRespWindowMs int `json:"raRespWindowMs"`
	// Msg3DelayMs: RAR -> RRCReconfigurationComplete on the granted PUSCH.
	Msg3DelayMs int `json:"msg3DelayMs"`
	// RachFailProb: probability that a preamble gets no response.
	RachFailProb float64 `json:"rachFailProb"`
	// PreambleTransMax: preamble attempts before giving up (random access
	// problem); the emulation then attaches anyway and logs it.
	PreambleTransMax int `json:"preambleTransMax"`
	// RachLess: Rel-18 RACH-less handover: after sync, the UE sends
	// RRCReconfigurationComplete on a preconfigured grant (no PRACH, no RAR).
	RachLess bool `json:"rachLess,omitempty"`
}

// Defaults: FR1, 30 kHz SCS, SSB every 20 ms, a PRACH occasion every 10 ms.
func (r ueReconfWithSync) withDefaults() ueReconfWithSync {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&r.SsbPeriodMs, 20)
	def(&r.PrachPeriodMs, 10)
	if r.PrachOffsetMs == nil || *r.PrachOffsetMs < 0 {
		nine := 9
		r.PrachOffsetMs = &nine
	}
	def(&r.RaRespWindowMs, 10)
	def(&r.PreambleTransMax, 10)
	if r.ProcMs < 0 {
		r.ProcMs = 0
	}
	if r.RachFailProb < 0 {
		r.RachFailProb = 0
	}
	if r.RachFailProb > 0.9 {
		r.RachFailProb = 0.9
	}
	return r
}

// forCell: the parameters for one target cell, with that cell's fixed frame
// phase (an fnv hash of its address, within one SSB period, in 0.5 ms steps).
func (r *ueReconfWithSync) forCell(cpIp string, cpPort int) *ueReconfWithSync {
	if r == nil {
		return nil
	}
	c := r.withDefaults()
	if c.CellPhaseMs == nil {
		h := fnv.New32a()
		_, _ = fmt.Fprintf(h, "%s:%d", cpIp, cpPort)
		ph := float64(h.Sum32()%uint32(2*c.SsbPeriodMs)) / 2
		c.CellPhaseMs = &ph
	}
	return &c
}
