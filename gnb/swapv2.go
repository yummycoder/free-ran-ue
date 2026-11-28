package gnb

// Role swap v2 (no Xn between a gNB and the N3IWF).
//
// The swap signalling goes through the AMF:
//   - gNB master -> N3IWF: NGAP HandoverRequired (TargetID = GlobalN3IWFID,
//     Source->Target container = XnHandoverContext JSON) -> HandoverCommand
//     (Target->Source container = XnHandoverAckMsg JSON) or
//     HandoverPreparationFailure.
//   - N3IWF master -> this gNB: NGAP HandoverRequest from the AMF (container =
//     XnHandoverContext JSON with SourceN3iwf) -> HandoverRequestAcknowledge
//     (container = XnHandoverAckMsg JSON) or HandoverFailure. The UE then
//     attaches here and this gNB sends one PathSwitchRequest whose DC
//     extension carries the N3IWF leg.
//
// Release of this gNB while it is the secondary (after a swap to the N3IWF):
// the UPF stops the leg and sends a GTP-U End Marker after its last DL packet;
// the AMF sends a UE Context Release Command. With both seen, this gNB sends
// the UE a data-plane end marker (after all DL it forwarded), waits for the UE
// to close the connections, then answers UE Context Release Complete.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

const (
	gtpMsgTypeEndMarker  = 0xfe
	hoPrepTimeout        = 12 * time.Second
	endMarkerWait        = 1 * time.Second
	ueSecondaryCloseWait = 1 * time.Second
)

type hoPrepResult struct {
	container []byte
	err       error
}

func ngapCauseRadioNetwork(v aper.Enumerated) *ie.Cause {
	return &ie.Cause{Choice: &ie.CauseRadioNetwork{Value: v}}
}

// ---- source: this gNB master -> N3IWF -------------------------------------

func (g *Gnb) processSwapToN3iwfViaAmf(ranUe *RanUe, pduSessionId int64, releaseSecondary bool) (*XnHandoverAckMsg, error) {
	hoCtx := XnHandoverContext{
		Imsi:              ranUe.GetMobileIdentityIMSI(),
		AmfUeNgapId:       ranUe.GetAmfUeId(),
		SourceRanUeNgapId: ranUe.GetRanUeId(),
		UlTeid:            hex.EncodeToString(ranUe.GetUlTeid()),
		SecondaryDlTeid:   hex.EncodeToString(ranUe.GetDlTeid()),
		SecondaryN3Ip:     g.ranN3Ip,
		PduSessionId:      pduSessionId,
		ReleaseSecondary:  releaseSecondary,
	}
	payload, err := json.Marshal(hoCtx)
	if err != nil {
		return nil, fmt.Errorf("marshal handover context: %v", err)
	}
	plmn := g.plmnId
	tai := g.tai
	transfer := aper.OctetString{0x00} // no data forwarding toward the N3IWF
	req := message.HandoverRequired{
		AMFUENGAPID:  &ie.AMFUENGAPID{Value: ranUe.GetAmfUeId()},
		RANUENGAPID:  &ie.RANUENGAPID{Value: ranUe.GetRanUeId()},
		HandoverType: &ie.HandoverType{Value: ie.HandoverTypePresentIntra5gs},
		Cause:        ngapCauseRadioNetwork(ie.CauseRadioNetworkPresentHandoverDesirableForRadioReason),
		TargetID: &ie.TargetID{Choice: &ie.TargetRANNodeID{
			GlobalRANNodeID: &ie.GlobalRANNodeID{Choice: &ie.GlobalN3IWFID{
				PLMNIdentity: &plmn,
				N3IWFID: &ie.N3IWFID{Choice: &ie.N3IWFIDForN3IWFID{
					Value: aper.BitString{Bytes: []byte{0x00, 0x87}, BitLength: 16},
				}},
			}},
			SelectedTAI: &tai,
		}},
		PDUSessionResourceListHORqd: &ie.PDUSessionResourceListHORqd{List: []ie.PDUSessionResourceItemHORqd{{
			PDUSessionID:             &ie.PDUSessionID{Value: pduSessionId},
			HandoverRequiredTransfer: &transfer,
		}}},
		SourceToTargetTransparentContainer: &ie.SourceToTargetTransparentContainer{Value: payload},
	}
	raw, err := req.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal HandoverRequired: %v", err)
	}
	ch := make(chan hoPrepResult, 1)
	g.hoPrepWaiters.Store(ranUe.GetRanUeId(), ch)
	defer g.hoPrepWaiters.Delete(ranUe.GetRanUeId())
	start := time.Now()
	if _, err := g.n2Conn.Write(raw); err != nil {
		return nil, fmt.Errorf("send HandoverRequired: %v", err)
	}
	g.NgapLog.Infof("Sent HandoverRequired (target: N3IWF, release old master: %v) for UE %s",
		releaseSecondary, hoCtx.Imsi)
	var res hoPrepResult
	select {
	case res = <-ch:
	case <-time.After(hoPrepTimeout):
		res.err = fmt.Errorf("timeout waiting for HandoverCommand")
	}
	if res.err != nil {
		return nil, res.err
	}
	var ack XnHandoverAckMsg
	if err := json.Unmarshal(res.container, &ack); err != nil {
		return nil, fmt.Errorf("decode target-to-source container: %v", err)
	}
	if !ack.Accepted || !ack.Deferred || !ack.TargetN3iwf {
		return nil, fmt.Errorf("N3IWF did not prepare the swap: %s", ack.Reason)
	}
	g.NgapLog.Infof("HandoverCommand for UE %s after %v (N3IWF relay %s:%d)", hoCtx.Imsi,
		time.Since(start), ack.TargetCpIp, ack.TargetCpPort)

	keep := !releaseSecondary
	targetJson, err := json.Marshal(ueHandoverTarget{
		CpIp: ack.TargetCpIp, CpPort: ack.TargetCpPort, N3iwf: true, KeepSecondary: keep,
	})
	if err != nil {
		return nil, err
	}
	// Not the master any more once the UE moves its N1; a failed swap
	// reverts the UE to this gNB's N1, which keeps working regardless.
	ranUe.handedOver = true
	if _, err := ranUe.GetN1Conn().Write(append([]byte(constant.UE_HANDOVER_COMMAND+" "), targetJson...)); err != nil {
		ranUe.handedOver = false
		return nil, fmt.Errorf("send handover command to UE: %v", err)
	}
	g.RanLog.Infof("Sent handover command to UE %s (target: N3IWF relay); this gNB stays the secondary until "+
		"the core releases it", hoCtx.Imsi)
	return &ack, nil
}

func (d *ngapDispatcher) handoverCommandProcessor(g *Gnb, msg *message.HandoverCommand) {
	if msg.RANUENGAPID == nil {
		g.NgapLog.Errorln("HandoverCommand without RAN UE NGAP ID")
		return
	}
	v, ok := g.hoPrepWaiters.Load(msg.RANUENGAPID.Value)
	if !ok {
		g.NgapLog.Warnf("HandoverCommand for RAN UE NGAP ID %d without a pending preparation", msg.RANUENGAPID.Value)
		return
	}
	var c []byte
	if msg.TargetToSourceTransparentContainer != nil {
		c = msg.TargetToSourceTransparentContainer.Value
	}
	select {
	case v.(chan hoPrepResult) <- hoPrepResult{container: c}:
	default:
	}
}

func (d *ngapDispatcher) handoverPreparationFailureProcessor(g *Gnb, msg *message.HandoverPreparationFailure) {
	if msg.RANUENGAPID == nil {
		return
	}
	v, ok := g.hoPrepWaiters.Load(msg.RANUENGAPID.Value)
	if !ok {
		return
	}
	cause := "unspecified"
	if msg.Cause != nil {
		cause = fmt.Sprintf("%+v", msg.Cause.Choice)
	}
	select {
	case v.(chan hoPrepResult) <- hoPrepResult{err: fmt.Errorf("HandoverPreparationFailure: %s", cause)}:
	default:
	}
}

// ---- target: N3IWF master -> this gNB ---------------------------------------

func (d *ngapDispatcher) handoverRequestProcessor(g *Gnb, msg *message.HandoverRequest) {
	if msg.AMFUENGAPID == nil {
		g.NgapLog.Errorln("HandoverRequest without AMF UE NGAP ID")
		return
	}
	amfId := msg.AMFUENGAPID.Value
	fail := func(why string) {
		g.NgapLog.Errorf("HandoverRequest (AMF UE NGAP ID %d) refused: %s", amfId, why)
		f := message.HandoverFailure{
			AMFUENGAPID: &ie.AMFUENGAPID{Value: amfId},
			Cause:       ngapCauseRadioNetwork(ie.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem),
		}
		if raw, err := f.MarshalBinary(); err == nil {
			_, _ = g.n2Conn.Write(raw)
		}
	}
	if msg.SourceToTargetTransparentContainer == nil {
		fail("no source-to-target container")
		return
	}
	var hoCtx XnHandoverContext
	if err := json.Unmarshal(msg.SourceToTargetTransparentContainer.Value, &hoCtx); err != nil {
		fail("decode handover context: " + err.Error())
		return
	}
	if !hoCtx.SourceN3iwf {
		fail("only a role swap back from the N3IWF is prepared through the AMF")
		return
	}
	if hoCtx.AmfUeNgapId == 0 {
		hoCtx.AmfUeNgapId = amfId
	}
	targetDlTeid := g.teidGenerator.AllocateTeid()
	g.pendingHandover.Store(hoCtx.Imsi, &pendingHandoverEntry{
		ctx:          hoCtx,
		targetDlTeid: targetDlTeid,
		ranUeNgapId:  -1,
	})
	ack := XnHandoverAckMsg{
		Accepted:     true,
		Deferred:     true,
		TargetCpIp:   g.ranControlPlaneIp,
		TargetCpPort: g.ranControlPlanePort,
		TargetDpIp:   g.ranDataPlaneIp,
		TargetDpPort: g.ranDataPlanePort,
	}
	payload, _ := json.Marshal(ack)
	// The UE's attach connection brings its own RAN UE NGAP ID; this one only
	// labels the preparation.
	ranId := g.ranUeNgapIdGenerator.AllocateRanUeId()
	g.ranUeNgapIdGenerator.ReleaseRanUeId(ranId)
	transfer := aper.OctetString{0x00}
	a := message.HandoverRequestAcknowledge{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: amfId},
		RANUENGAPID: &ie.RANUENGAPID{Value: ranId},
		PDUSessionResourceAdmittedList: &ie.PDUSessionResourceAdmittedList{List: []ie.PDUSessionResourceAdmittedItem{{
			PDUSessionID:                       &ie.PDUSessionID{Value: hoCtx.PduSessionId},
			HandoverRequestAcknowledgeTransfer: &transfer,
		}}},
		TargetToSourceTransparentContainer: &ie.TargetToSourceTransparentContainer{Value: payload},
	}
	raw, err := a.MarshalBinary()
	if err != nil {
		g.pendingHandover.Delete(hoCtx.Imsi)
		fail("marshal HandoverRequestAcknowledge: " + err.Error())
		return
	}
	if _, err := g.n2Conn.Write(raw); err != nil {
		g.pendingHandover.Delete(hoCtx.Imsi)
		g.NgapLog.Errorf("send HandoverRequestAcknowledge: %v", err)
		return
	}
	g.NgapLog.Infof("HandoverRequest from the AMF for UE %s (role swap back from the N3IWF) prepared; "+
		"awaiting the UE attach", hoCtx.Imsi)
}

// ---- End Marker and graceful release of this gNB as the secondary -----------

// handleEndMarker is called by the (single, in-order) N3 reader for a GTP-U
// End Marker: every DL packet of that TEID was forwarded before it.
func handleEndMarker(gtpPacket []byte, ranDataPlaneServer *net.UDPConn, dlTeidToUe interface {
	Load(any) (any, bool)
}, g *Gnb) {
	if len(gtpPacket) < 8 {
		return
	}
	teid := hex.EncodeToString(gtpPacket[4:8])
	v, ok := dlTeidToUe.Load(teid)
	if !ok {
		g.GtpLog.Infof("GTP-U End Marker for unknown DL TEID %s", teid)
		return
	}
	ranUe, ok := v.(*RanUe)
	if !ok {
		g.GtpLog.Infof("GTP-U End Marker for DL TEID %s (Xn UE): ignored", teid)
		return
	}
	ranUe.endMarkerSeen.Store(true)
	g.GtpLog.Infof("GTP-U End Marker for UE %s (DL TEID %s)", ranUe.GetMobileIdentityIMSI(), teid)
	if gen := ranUe.dlEndOnEm.Swap(0); gen != 0 {
		g.sendUeDpEndMarker(ranUe, gen, "UPF End Marker")
	}
}

// releaseSecondaryAfterEndMarker answers the AMF's UE Context Release Command
// for this gNB as the secondary: deliver everything up to the End Marker, end
// the UE's data plane in band, let the UE close, then confirm.
func (g *Gnb) releaseSecondaryAfterEndMarker(ranUe *RanUe) {
	if !ranUe.releasing.CompareAndSwap(false, true) {
		return
	}
	imsi := ranUe.GetMobileIdentityIMSI()
	start := time.Now()
	deadline := start.Add(endMarkerWait)
	for !ranUe.endMarkerSeen.Load() && time.Now().Before(deadline) {
		time.Sleep(500 * time.Microsecond)
	}
	emWait := time.Since(start)
	sawEm := ranUe.endMarkerSeen.Load()
	if !sawEm {
		g.RanLog.Warnf("Secondary release of UE %s: release without end marker (none within %v)", imsi, endMarkerWait)
	}
	// DL to the UE goes out in order on the UDP data plane: the in-band end
	// marker follows the last DL packet.
	if addr := ranUe.GetDataPlaneAddress(); addr != nil && g.ranDataPlaneServer != nil {
		if _, err := g.ranDataPlaneServer.WriteToUDP([]byte(constant.UE_DATA_PLANE_END_MARKER), addr); err != nil {
			g.RanLog.Warnf("Secondary release of UE %s: send data-plane end marker: %v", imsi, err)
		}
	}
	// The UE closes its connections to this gNB on the end marker.
	closeDeadline := time.Now().Add(ueSecondaryCloseWait)
	for time.Now().Before(closeDeadline) {
		if _, live := g.ranUeConns.Load(ranUe.GetRanUeId()); !live {
			break
		}
		time.Sleep(time.Millisecond)
	}
	_, stillOpen := g.ranUeConns.Load(ranUe.GetRanUeId())
	complete, err := getNgapUeContextReleaseCompleteMessage(ranUe.GetAmfUeId(), ranUe.GetRanUeId(),
		[]int64{constant.PDU_SESSION_ID}, g.plmnId, g.tai, g.gnbId)
	if err != nil {
		g.NgapLog.Errorf("Secondary release of UE %s: build UE Context Release Complete: %v", imsi, err)
	} else if _, err := g.n2Conn.Write(complete); err != nil {
		g.NgapLog.Errorf("Secondary release of UE %s: send UE Context Release Complete: %v", imsi, err)
	}
	if stillOpen {
		g.RanLog.Warnf("Secondary release of UE %s: UE did not close within %v; closing", imsi, ueSecondaryCloseWait)
		_ = ranUe.GetN1Conn().Close()
	}
	g.RanLog.Infof("Secondary release of UE %s done in %v (end marker: %v after %v)", imsi,
		time.Since(start), sawEm, emWait)
}

// isRoleSwapRelease: the AMF releases this gNB as the secondary of a role
// swap (cause radioNetwork release-due-to-CN-detected-mobility).
func isRoleSwapRelease(msg *message.UEContextReleaseCommand) bool {
	if msg == nil || msg.Cause == nil {
		return false
	}
	rn, ok := msg.Cause.Choice.(*ie.CauseRadioNetwork)
	return ok && rn.Value == ie.CauseRadioNetworkPresentReleaseDueToCnDetectedMobility
}
