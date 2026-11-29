package gnb

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

// Handover notice for transport-layer handover awareness (experiment).
//
// 3GPP gives the UE advance notice of a handover through Conditional Handover
// (CHO, TS 38.300 9.2.3.4, TS 38.331 ConditionalReconfiguration): after the
// target has acknowledged the Handover Request, the source sends the UE an
// RRCReconfiguration carrying conditionalReconfiguration ->
// condReconfigToAddModList -> CondReconfigToAddMod {condReconfigId,
// condExecutionCond, condRRCReconfig (the target's reconfigurationWithSync)}.
// The UE keeps its source link and executes when the condition holds.
//
// The source sends that message here (UE_COND_RECONFIG) with the Rel-17
// time-based execution condition condEventT1 {t1-Threshold, duration}: the
// source plans the execution noticeMs ahead. The emulator has no radio
// measurements, so the time condition is the only one both sides can
// evaluate; the source then executes the handover at t1 with the existing
// command (UPF hold, end marker, re-anchor), which keeps the lossless data
// plane steps in order. The UE uses the notice to tell its transport
// (transportHint) before it loses the MN link.

// hoHintOpts: per-handover options of the transport-hint experiment.
type hoHintOpts struct {
	// Hint: the UE tells its transport about the handover (MPQUIC path
	// status) at the notice, or at the command when there is no notice.
	Hint bool
	// NoticeMs: < 0 no notice (plain handover command); >= 0 send the CHO
	// notice and execute NoticeMs later.
	NoticeMs int
	// InterruptMs: emulated radio interruption at execution (RACH to the
	// target); the UE waits this long before it attaches to the target.
	InterruptMs int
	// Radio: emulated target-cell access (radioaccess.go); replaces
	// InterruptMs when set.
	Radio *ueReconfWithSync
}

// ueCondReconfig is the CHO notice, field names after TS 38.331.
type ueCondReconfig struct {
	CondReconfigId    int                 `json:"condReconfigId"`
	TargetCell        ueHandoverTarget    `json:"condRRCReconfig"`
	CondExecutionCond ueCondExecutionCond `json:"condExecutionCond"`
	// NoticeMs: the same execution time relative to sending, for a receiver
	// whose clock is not synchronized with the gNB's.
	NoticeMs      int  `json:"noticeMs"`
	TransportHint bool `json:"transportHint,omitempty"`
}

type ueCondExecutionCond struct {
	CondEventT1 ueCondEventT1 `json:"condEventT1"`
}

// ueCondEventT1: t1-Threshold as unix ms (38.331 uses UTC in 10 ms units),
// duration in ms (38.331: 100 ms units).
type ueCondEventT1 struct {
	T1ThresholdUnixMs int64 `json:"t1ThresholdUnixMs"`
	DurationMs        int   `json:"durationMs"`
}

const condEventT1DurationMs = 1000

// sendUeDpPathSwitched: in-band marker on the UE's (new) data plane after the
// PathSwitchRequestAcknowledge, so the UE resumes its transport's MN path only
// when the core really delivers DL here (until then the UPF holds it). Sent
// at 0, 2 and 5 ms (a datagram can be dropped); the UE uses the first.
func (g *Gnb) sendUeDpPathSwitched(ranUe *RanUe) {
	send := func() {
		addr := ranUe.GetDataPlaneAddress()
		if addr == nil {
			return
		}
		if _, err := g.ranDataPlaneServer.WriteToUDP([]byte(constant.UE_DATA_PLANE_PATH_SWITCHED), addr); err != nil {
			g.RanLog.Debugf("dp path-switched marker: %v", err)
		}
	}
	send()
	go func() {
		time.Sleep(2 * time.Millisecond)
		send()
		time.Sleep(3 * time.Millisecond)
		send()
	}()
	g.RanLog.Infof("Sent data-plane path-switched marker to UE %s", ranUe.GetMobileIdentityIMSI())
}

// sendHandoverNotice sends the CHO notice for the prepared target and waits
// until its execution time.
func (g *Gnb) sendHandoverNotice(ranUe *RanUe, ack *XnHandoverAckMsg, opts hoHintOpts) error {
	t1 := time.Now().Add(time.Duration(opts.NoticeMs) * time.Millisecond)
	notice := ueCondReconfig{
		CondReconfigId: 1,
		TargetCell: ueHandoverTarget{
			CpIp:   ack.TargetCpIp,
			CpPort: ack.TargetCpPort,
			DpIp:   ack.TargetDpIp,
			DpPort: ack.TargetDpPort,
		},
		CondExecutionCond: ueCondExecutionCond{CondEventT1: ueCondEventT1{
			T1ThresholdUnixMs: t1.UnixMilli(),
			DurationMs:        condEventT1DurationMs,
		}},
		NoticeMs:      opts.NoticeMs,
		TransportHint: opts.Hint,
	}
	raw, err := json.Marshal(notice)
	if err != nil {
		return fmt.Errorf("marshal handover notice: %v", err)
	}
	if _, err := ranUe.GetN1Conn().Write(append([]byte(constant.UE_COND_RECONFIG+" "), raw...)); err != nil {
		return fmt.Errorf("send handover notice to UE: %v", err)
	}
	g.RanLog.Infof("Sent CHO notice to UE %s: target %s:%d, execution in %d ms (transport hint %v)",
		ranUe.GetMobileIdentityIMSI(), ack.TargetCpIp, ack.TargetCpPort, opts.NoticeMs, opts.Hint)
	// A minimum gap keeps the notice and the command in separate reads at
	// the UE (N1 messages are not length-framed).
	if d := time.Until(t1); d > 2*time.Millisecond {
		time.Sleep(d)
	} else {
		time.Sleep(2 * time.Millisecond)
	}
	return nil
}
