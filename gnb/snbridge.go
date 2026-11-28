package gnb

import (
	"fmt"
	"time"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

// SN bridge for the MN handover (experiment branch feat/mnho-sn-bridge).
//
// Before the UE leaves the source gNB, the source asks the core to carry the
// MN-leg DL on the SN leg (the N3IWF): PDU Session Resource Notify with every
// QoS flow "not-fulfilled". The SMF sets the primary DL FAR to DROP + SNDEM;
// the UPF removes the MN path from the DL path set (its flows hash to the
// N3IWF path) and sends a GTP-U End Marker to this gNB after the last packet.
// The End Marker (consumed by handleEndMarker) is the confirmation. The
// target's PathSwitch restores FORW with the target's tunnel, so the flows
// return to the MN leg. "fulfilled" aborts (flows back on the source).
//
// Enabled per request: {"snBridge": true} on POST /api/gnb/ue/handover.
// {"upfBuffer": true} instead holds the MN DL at the UPF (same Notify, plus
// the flow in the released list; branch feat/mnho-upf-buffer).

const (
	snBridgeQfi   = 1
	bridgeEmWait  = 200 * time.Millisecond
	bridgeEmPoll  = 200 * time.Microsecond
	notifyNotFulf = ie.NotificationCausePresentNotFulfilled
	notifyFulfill = ie.NotificationCausePresentFulfilled
)

// mnDlHold is what the core does with the MN-leg DL while the UE moves.
type mnDlHold int

const (
	holdSnBridge  mnDlHold = iota // carry it on the SN leg (snbridge.go)
	holdUpfBuffer                 // buffer it at the UPF (upfbuffer.go)
)

func (h mnDlHold) String() string {
	if h == holdUpfBuffer {
		return "UPF buffer"
	}
	return "SN bridge"
}

// buildNotifyTransfer: QoS flow snBridgeQfi with cause; for the UPF buffer
// the same flow is also in the released list (cause handover desirable),
// which the SMF reads as "hold at the UPF" instead of "move to the SN leg".
func buildNotifyTransfer(cause aper.Enumerated, hold mnDlHold) ([]byte, error) {
	transfer := ie.PDUSessionResourceNotifyTransfer{
		QosFlowNotifyList: &ie.QosFlowNotifyList{
			List: []ie.QosFlowNotifyItem{{
				QosFlowIdentifier: &ie.QosFlowIdentifier{Value: snBridgeQfi},
				NotificationCause: &ie.NotificationCause{Value: cause},
			}},
		},
	}
	if hold == holdUpfBuffer && cause == notifyNotFulf {
		transfer.QosFlowReleasedList = &ie.QosFlowListWithCause{
			List: []ie.QosFlowWithCauseItem{{
				QosFlowIdentifier: &ie.QosFlowIdentifier{Value: snBridgeQfi},
				Cause: &ie.Cause{Choice: &ie.CauseRadioNetwork{
					Value: ie.CauseRadioNetworkPresentHandoverDesirableForRadioReason}},
			}},
		}
	}
	return ie.MarshalBinary(&transfer)
}

func buildSnBridgeNotify(amfUeNgapId, ranUeNgapId, pduSessionId int64, cause aper.Enumerated) ([]byte, error) {
	return buildMnDlHoldNotify(amfUeNgapId, ranUeNgapId, pduSessionId, cause, holdSnBridge)
}

func buildMnDlHoldNotify(amfUeNgapId, ranUeNgapId, pduSessionId int64, cause aper.Enumerated, hold mnDlHold) ([]byte, error) {
	raw, err := buildNotifyTransfer(cause, hold)
	if err != nil {
		return nil, fmt.Errorf("marshal notify transfer: %v", err)
	}
	octets := aper.OctetString(raw)
	msg := message.PDUSessionResourceNotify{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: amfUeNgapId},
		RANUENGAPID: &ie.RANUENGAPID{Value: ranUeNgapId},
		PDUSessionResourceNotifyList: &ie.PDUSessionResourceNotifyList{
			List: []ie.PDUSessionResourceNotifyItem{{
				PDUSessionID:                     &ie.PDUSessionID{Value: pduSessionId},
				PDUSessionResourceNotifyTransfer: &octets,
			}},
		},
	}
	return msg.MarshalBinary()
}

func (g *Gnb) sendSnBridgeNotify(ranUe *RanUe, pduSessionId int64, cause aper.Enumerated) error {
	return g.sendMnDlHoldNotify(ranUe, pduSessionId, cause, holdSnBridge)
}

func (g *Gnb) sendMnDlHoldNotify(ranUe *RanUe, pduSessionId int64, cause aper.Enumerated, hold mnDlHold) error {
	raw, err := buildMnDlHoldNotify(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), pduSessionId, cause, hold)
	if err != nil {
		return err
	}
	if _, err := g.n2Conn.Write(raw); err != nil {
		return fmt.Errorf("send notify: %v", err)
	}
	return nil
}

// startSnBridge redirects the UE's MN-leg DL to the SN leg and waits for the
// UPF's End Marker. Returns true when the bridge is up (every MN DL packet sent
// before the redirect has reached this gNB's N3 reader, and was delivered to
// the UE on the old data plane, which is still attached).
func (g *Gnb) startSnBridge(ranUe *RanUe, pduSessionId int64) bool {
	return g.startMnDlHold(ranUe, pduSessionId, holdSnBridge)
}

// startMnDlHold asks the core to hold the MN-leg DL (SN bridge or UPF
// buffer) and waits for the UPF's End Marker on this gNB's tunnel.
func (g *Gnb) startMnDlHold(ranUe *RanUe, pduSessionId int64, hold mnDlHold) bool {
	imsi := ranUe.GetMobileIdentityIMSI()
	ranUe.endMarkerSeen.Store(false)
	start := time.Now()
	if err := g.sendMnDlHoldNotify(ranUe, pduSessionId, notifyNotFulf, hold); err != nil {
		g.XnLog.Warnf("%v for UE %s: %v (handover continues without it)", hold, imsi, err)
		return false
	}
	deadline := start.Add(bridgeEmWait)
	for !ranUe.endMarkerSeen.Load() && time.Now().Before(deadline) {
		time.Sleep(bridgeEmPoll)
	}
	if !ranUe.endMarkerSeen.Load() {
		g.XnLog.Warnf("%v for UE %s: no End Marker within %v (handover continues; Xn forwarding catches the rest)",
			hold, imsi, bridgeEmWait)
		return false
	}
	if hold == holdUpfBuffer {
		g.XnLog.Infof("UPF buffer up for UE %s after %v (MN DL now held at the UPF)", imsi, time.Since(start))
	} else {
		g.XnLog.Infof("SN bridge up for UE %s after %v (MN DL now via the SN leg)", imsi, time.Since(start))
	}
	return true
}

// abortSnBridge brings the MN flows back to this gNB after a failed handover.
func (g *Gnb) abortSnBridge(ranUe *RanUe, pduSessionId int64) {
	g.abortMnDlHold(ranUe, pduSessionId, holdSnBridge)
}

// abortMnDlHold ("fulfilled") ends either hold: the SMF knows which is up.
func (g *Gnb) abortMnDlHold(ranUe *RanUe, pduSessionId int64, hold mnDlHold) {
	if err := g.sendMnDlHoldNotify(ranUe, pduSessionId, notifyFulfill, hold); err != nil {
		g.XnLog.Errorf("%v abort for UE %s: %v", hold, ranUe.GetMobileIdentityIMSI(), err)
		return
	}
	g.XnLog.Warnf("%v aborted for UE %s: MN DL back on this gNB", hold, ranUe.GetMobileIdentityIMSI())
}
