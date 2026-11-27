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

const (
	snBridgeQfi   = 1
	bridgeEmWait  = 200 * time.Millisecond
	bridgeEmPoll  = 200 * time.Microsecond
	notifyNotFulf = ie.NotificationCausePresentNotFulfilled
	notifyFulfill = ie.NotificationCausePresentFulfilled
)

func buildSnBridgeNotify(amfUeNgapId, ranUeNgapId, pduSessionId int64, cause aper.Enumerated) ([]byte, error) {
	transfer := ie.PDUSessionResourceNotifyTransfer{
		QosFlowNotifyList: &ie.QosFlowNotifyList{
			List: []ie.QosFlowNotifyItem{{
				QosFlowIdentifier: &ie.QosFlowIdentifier{Value: snBridgeQfi},
				NotificationCause: &ie.NotificationCause{Value: cause},
			}},
		},
	}
	raw, err := ie.MarshalBinary(&transfer)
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
	raw, err := buildSnBridgeNotify(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), pduSessionId, cause)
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
	imsi := ranUe.GetMobileIdentityIMSI()
	ranUe.endMarkerSeen.Store(false)
	start := time.Now()
	if err := g.sendSnBridgeNotify(ranUe, pduSessionId, notifyNotFulf); err != nil {
		g.XnLog.Warnf("SN bridge for UE %s: %v (handover continues without it)", imsi, err)
		return false
	}
	deadline := start.Add(bridgeEmWait)
	for !ranUe.endMarkerSeen.Load() && time.Now().Before(deadline) {
		time.Sleep(bridgeEmPoll)
	}
	if !ranUe.endMarkerSeen.Load() {
		g.XnLog.Warnf("SN bridge for UE %s: no End Marker within %v (handover continues; Xn forwarding catches the rest)",
			imsi, bridgeEmWait)
		return false
	}
	g.XnLog.Infof("SN bridge up for UE %s after %v (MN DL now via the SN leg)", imsi, time.Since(start))
	return true
}

// abortSnBridge brings the MN flows back to this gNB after a failed handover.
func (g *Gnb) abortSnBridge(ranUe *RanUe, pduSessionId int64) {
	if err := g.sendSnBridgeNotify(ranUe, pduSessionId, notifyFulfill); err != nil {
		g.XnLog.Errorf("SN bridge abort for UE %s: %v", ranUe.GetMobileIdentityIMSI(), err)
		return
	}
	g.XnLog.Warnf("SN bridge aborted for UE %s: MN DL back on this gNB", ranUe.GetMobileIdentityIMSI())
}
