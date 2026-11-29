package gnb

// NR-DC Xn handover support (phase 1 plumbing).
//
// Xn frames gain a leading type byte (see XnPdu). Type 0 is the existing
// raw-NGAP relay used by the DC establishment flow; types 1/2 carry the
// handover context transfer as JSON. The target gNB, on receiving a
// handover request, allocates its own RAN UE NGAP ID and DL TEID, sends a
// PathSwitchRequest (with the NR-DC AdditionalDLQosFlowPerTNLInformation
// extension) to the AMF on its own N2 association, waits for the
// Acknowledge, and answers the source over the same Xn connection.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/util"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/gin-gonic/gin"
)

const (
	XnTypeNgap             byte = 0
	XnTypeHandoverRequest  byte = 1
	XnTypeHandoverAck      byte = 2
	XnTypeHandoverComplete byte = 3
	XnTypeForward          byte = 4 // forwarded DL user data (source MN -> target MN during handover)
)

// XnHandoverContext is the UE context the source gNB transfers to the
// handover target. TEIDs travel as hex strings.
type XnHandoverContext struct {
	Imsi              string `json:"imsi"`
	AmfUeNgapId       int64  `json:"amfUeNgapId"`
	SourceRanUeNgapId int64  `json:"sourceRanUeNgapId"`
	UlTeid            string `json:"ulTeid"`    // UPF UL TEID (primary leg)
	SecondaryDlTeid   string `json:"secDlTeid"` // DL TEID of the leg that stays/becomes secondary
	SecondaryN3Ip     string `json:"secN3Ip"`   // N3 address of that secondary leg
	PduSessionId      int64  `json:"pduSessionId"`
	// ReleaseSecondary requests the deferred flow with post-switch collapse of
	// the DC leg onto the target (see completePendingHandover).
	ReleaseSecondary bool `json:"releaseSecondary,omitempty"`
	// SourceN3iwf marks a role swap back from an N3IWF master: the source (the
	// N3IWF) stays as the secondary. SecondaryDlTeid/SecondaryN3Ip are its leg,
	// which the target re-adds as the NR-DC leg after the path switch.
	SourceN3iwf bool `json:"sourceN3iwf,omitempty"`
}

// XnHandoverAckMsg is the target's answer: where the UE should re-anchor.
type XnHandoverAckMsg struct {
	Accepted      bool   `json:"accepted"`
	Reason        string `json:"reason,omitempty"`
	TargetCpIp    string `json:"targetCpIp"`
	TargetCpPort  int    `json:"targetCpPort"`
	TargetDpIp    string `json:"targetDpIp"`
	TargetDpPort  int    `json:"targetDpPort"`
	UlPrimaryTeid string `json:"ulPrimaryTeid"` // from PathSwitchRequestAcknowledge
	UlDcTeid      string `json:"ulDcTeid"`
	// Deferred marks the two-phase (MN->MN') flow: the target has prepared
	// the handover but will only send the PathSwitchRequest after the UE
	// re-anchors. The source must push UE_HANDOVER_COMMAND and then wait
	// for an XnTypeHandoverComplete frame on the same Xn connection.
	Deferred bool `json:"deferred,omitempty"`
	// TargetN3iwf marks an N3IWF target (MN role swap to the N3IWF): the UE
	// re-anchors its N1 to TargetCpIp:TargetCpPort through its signalling
	// IPsec SA and keeps its existing N3IWF user-plane leg (no new DP).
	TargetN3iwf bool `json:"targetN3iwf,omitempty"`
}

// ueHandoverTarget is the payload of UE_HANDOVER_COMMAND pushed to the UE
// over N1: where to re-anchor its control and data planes.
type ueHandoverTarget struct {
	CpIp   string `json:"cpIp"`
	CpPort int    `json:"cpPort"`
	DpIp   string `json:"dpIp"`
	DpPort int    `json:"dpPort"`
	// N3iwf: the new master is the N3IWF (see XnHandoverAckMsg.TargetN3iwf).
	N3iwf bool `json:"n3iwf,omitempty"`
	// KeepSecondary: the old master stays as the secondary; the UE keeps its
	// old CP/DP connections until a "secondary release".
	KeepSecondary bool `json:"keepSecondary,omitempty"`
	// SnBridge: the MN DL rides the SN leg during this handover; the UE moves
	// its MN uplink to the SN leg until the target is ready.
	SnBridge bool `json:"snBridge,omitempty"`
	// DpEndMarker: make-before-break. The source sends an in-band data-plane
	// end marker after its last direct DL; the UE keeps reading the old data
	// plane until it, holding the new one's DL, then closes it.
	DpEndMarker bool `json:"dpEndMarker,omitempty"`
	// DpEndAtCommand: the source ends its direct DL at the handover command
	// (hold End Marker seen or Xn forwarding up), so once the old data plane
	// is empty the UE may stop waiting for a (dropped) end marker.
	DpEndAtCommand bool `json:"dpEndAtCommand,omitempty"`
	// TransportHint (experiment, hohint.go): the UE tells its transport that
	// the MN path is about to be interrupted (if no CHO notice did already)
	// and when it is usable again.
	TransportHint bool `json:"transportHint,omitempty"`
	// InterruptMs (experiment): emulated radio interruption; the UE waits
	// this long before it attaches to the target.
	InterruptMs int `json:"interruptMs,omitempty"`
	// ReconfWithSync (experiment, radioaccess.go): the target cell's sync and
	// random access parameters; the UE emulates the Uu access with them.
	ReconfWithSync *ueReconfWithSync `json:"reconfigurationWithSync,omitempty"`
}

// pendingHandoverEntry is stored on the target between the Xn handover
// request and the UE's control-plane re-attach.
type pendingHandoverEntry struct {
	ctx          XnHandoverContext
	xnConn       net.Conn // held open for the XnTypeHandoverComplete reply (deferred flow)
	release      bool     // swap-with-release: collapse the secondary onto this gNB after the switch
	targetDlTeid []byte
	ranUeNgapId  int64
}

type pathSwitchAckResult struct {
	ulPrimaryTeid []byte
	ulDcTeid      []byte
	err           error
}

// buildPathSwitchRequestWithDC builds the NGAP PathSwitchRequest for this
// gNB as the new master: primary DL tunnel = (g.ranN3Ip, newDlTeid), and
// the NR-DC extension carrying the secondary DL tunnel unchanged.
func (g *Gnb) buildPathSwitchRequestWithDC(
	includeDcExt bool,
	ranUeNgapId, amfUeNgapId, pduSessionId int64,
	newDlTeid []byte, secondaryDlTeid []byte, secondaryN3Ip string,
) ([]byte, error) {
	transfer := ie.PathSwitchRequestTransfer{
		DLNGUUPTNLInformation: &ie.UPTransportLayerInformation{
			Choice: &ie.GTPTunnel{
				GTPTEID: &ie.GTPTEID{Value: newDlTeid},
				TransportLayerAddress: &ie.TransportLayerAddress{
					Value: ngapConvertIPAddressToNgap(g.ranN3Ip),
				},
			},
		},
		QosFlowAcceptedList: &ie.QosFlowAcceptedList{
			List: []ie.QosFlowAcceptedItem{
				{QosFlowIdentifier: &ie.QosFlowIdentifier{Value: 1}},
			},
		},
	}
	// The DC extension is deliberately optional. When absent, the SMF
	// (merge/nrdc HandlePathSwitchRequestTransfer) leaves DCTunnel and the
	// secondary-leg FARs byte-identical - which is exactly the semantics of
	// an MN->MN' handover with the SN unchanged, and it sidesteps the
	// unconditional SendEndMarker on the secondary leg.
	if includeDcExt {
		transfer.IEExtensions = &ie.ProtocolExtensionContainerPathSwitchRequestTransferExtIEs{
			List: []ie.PathSwitchRequestTransferExtIEs{
				{
					Id:          &ie.ProtocolExtensionID{Value: 155},
					Criticality: &ie.Criticality{Value: ie.CriticalityPresentIgnore},
					AdditionalDLQosFlowPerTNLInformation: &ie.QosFlowPerTNLInformationList{
						List: []ie.QosFlowPerTNLInformationItem{
							buildDCQosFlowPerTNLInformationItem(secondaryDlTeid, secondaryN3Ip),
						},
					},
				},
			},
		}
	}
	transferBytes, err := ie.MarshalBinary(&transfer)
	if err != nil {
		return nil, fmt.Errorf("marshal PathSwitchRequestTransfer: %v", err)
	}
	transferOctet := aper.OctetString(transferBytes)

	full := aper.BitString{Bytes: []byte{0xff, 0xff}, BitLength: 16}
	psReq := message.PathSwitchRequest{
		RANUENGAPID:             &ie.RANUENGAPID{Value: ranUeNgapId},
		SourceAMFUENGAPID:       &ie.AMFUENGAPID{Value: amfUeNgapId},
		UserLocationInformation: buildUserLocationInformationNR(g.plmnId, g.tai, g.gnbId),
		UESecurityCapabilities: &ie.UESecurityCapabilities{
			NRencryptionAlgorithms:             &ie.NRencryptionAlgorithms{Value: full},
			NRintegrityProtectionAlgorithms:    &ie.NRintegrityProtectionAlgorithms{Value: full},
			EUTRAencryptionAlgorithms:          &ie.EUTRAencryptionAlgorithms{Value: full},
			EUTRAintegrityProtectionAlgorithms: &ie.EUTRAintegrityProtectionAlgorithms{Value: full},
		},
		PDUSessionResourceToBeSwitchedDLList: &ie.PDUSessionResourceToBeSwitchedDLList{
			List: []ie.PDUSessionResourceToBeSwitchedDLItem{
				{
					PDUSessionID:              &ie.PDUSessionID{Value: pduSessionId},
					PathSwitchRequestTransfer: &transferOctet,
				},
			},
		},
	}
	return psReq.MarshalBinary()
}

// pathSwitchRequestAcknowledgeProcessor runs on the NGAP dispatcher when
// the AMF acknowledges our PathSwitchRequest. It extracts both UL tunnels
// and hands them to the waiting handover processor.
func (d *ngapDispatcher) pathSwitchRequestAcknowledgeProcessor(g *Gnb, msg *message.PathSwitchRequestAcknowledge) {
	res := pathSwitchAckResult{}

	if msg.PDUSessionResourceSwitchedList == nil || len(msg.PDUSessionResourceSwitchedList.List) == 0 {
		res.err = fmt.Errorf("PathSwitchRequestAcknowledge without switched list")
		g.deliverPathSwitchAck(msg.RANUENGAPID, res)
		return
	}
	item := msg.PDUSessionResourceSwitchedList.List[0]
	if item.PathSwitchRequestAcknowledgeTransfer == nil {
		res.err = fmt.Errorf("switched item without acknowledge transfer")
		g.deliverPathSwitchAck(msg.RANUENGAPID, res)
		return
	}

	var ackTransfer ie.PathSwitchRequestAcknowledgeTransfer
	if err := ie.UnmarshalBinary(*item.PathSwitchRequestAcknowledgeTransfer, &ackTransfer); err != nil {
		res.err = fmt.Errorf("unmarshal acknowledge transfer: %v", err)
		g.deliverPathSwitchAck(msg.RANUENGAPID, res)
		return
	}

	if ackTransfer.ULNGUUPTNLInformation != nil {
		if gtp, ok := ackTransfer.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && gtp.GTPTEID != nil {
			res.ulPrimaryTeid = gtp.GTPTEID.Value
		}
	}
	if ackTransfer.IEExtensions != nil {
		for _, ext := range ackTransfer.IEExtensions.List {
			if ext.AdditionalNGUUPTNLInformation != nil && len(ext.AdditionalNGUUPTNLInformation.List) > 0 {
				pair := ext.AdditionalNGUUPTNLInformation.List[0]
				if pair.ULNGUUPTNLInformation != nil {
					if gtp, ok := pair.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && gtp.GTPTEID != nil {
						res.ulDcTeid = gtp.GTPTEID.Value
					}
				}
			}
		}
	}
	if res.ulPrimaryTeid == nil {
		res.err = fmt.Errorf("acknowledge transfer without UL tunnel")
	}
	g.NgapLog.Infof("Path Switch acknowledged: UL primary TEID %s, UL DC TEID %s",
		hex.EncodeToString(res.ulPrimaryTeid), hex.EncodeToString(res.ulDcTeid))
	g.deliverPathSwitchAck(msg.RANUENGAPID, res)
}

func (g *Gnb) deliverPathSwitchAck(ranUeNgapId *ie.RANUENGAPID, res pathSwitchAckResult) {
	if ranUeNgapId == nil {
		g.NgapLog.Warnln("PathSwitchRequestAcknowledge without RANUENGAPID")
		return
	}
	if ch, ok := g.pathSwitchAckChans.Load(ranUeNgapId.Value); ok {
		ch.(chan pathSwitchAckResult) <- res
	} else {
		g.NgapLog.Warnf("No waiter for PathSwitch ack (ranUeNgapId %d)", ranUeNgapId.Value)
	}
}

// xnHandoverRequestProcessor runs on the HANDOVER TARGET when the source
// gNB transfers the UE context over Xn. It performs the path switch toward
// the AMF and answers the source with the re-anchor endpoints.
func xnHandoverRequestProcessor(g *Gnb, conn net.Conn, xnPdu *XnPdu) {
	g.XnLog.Infoln("Processing XN Handover Request")

	var hoCtx XnHandoverContext
	if err := json.Unmarshal(xnPdu.Data, &hoCtx); err != nil {
		g.XnLog.Errorf("Error unmarshal handover context: %v", err)
		xnHandoverReply(g, conn, hoCtx.Imsi, XnHandoverAckMsg{Accepted: false, Reason: err.Error()})
		return
	}
	g.XnLog.Tracef("Handover context: %+v", hoCtx)

	secondaryDlTeid, err := hex.DecodeString(hoCtx.SecondaryDlTeid)
	if err != nil {
		g.XnLog.Errorf("Error decode secondary DL TEID: %v", err)
		xnHandoverReply(g, conn, hoCtx.Imsi, XnHandoverAckMsg{Accepted: false, Reason: err.Error()})
		return
	}

	ranUeNgapId := g.ranUeNgapIdGenerator.AllocateRanUeId()

	// Role swap (MN->SN): if this gNB already serves the UE's secondary leg,
	// reuse that leg's DL TEID as the new primary. DL forwarding to the UE
	// then works the instant the UPF's FAR rewrite lands - no UE re-anchor
	// needed for the data plane. A fresh TEID is only allocated when this
	// gNB has no existing leg for the UE (the MN->MN' case).
	var targetDlTeid []byte
	g.xnUeConns.Range(func(key, value any) bool {
		if xnUe, ok := key.(*XnUe); ok && xnUe.GetIMSI() == hoCtx.Imsi {
			targetDlTeid = xnUe.GetDlTeid()
			return false
		}
		return true
	})
	reusedLeg := targetDlTeid != nil
	if !reusedLeg {
		targetDlTeid = g.teidGenerator.AllocateTeid()
	}
	g.XnLog.Infof("Handover target DL TEID %s (reused existing leg: %v)",
		hex.EncodeToString(targetDlTeid), reusedLeg)

	if !reusedLeg || hoCtx.ReleaseSecondary {
		// Deferred (two-phase) flow. Taken for MN->MN' (no existing leg: DL
		// delivered here would be undeliverable until the UE re-anchors) and
		// for swap-with-release (existing leg reused, but the UE must
		// re-anchor before the switch so the old master can be fully
		// released afterwards). Prepare, ack with our endpoints, and only
		// send the PathSwitchRequest once the UE has attached.
		g.ranUeNgapIdGenerator.ReleaseRanUeId(ranUeNgapId) // attach conn brings its own
		g.pendingHandover.Store(hoCtx.Imsi, &pendingHandoverEntry{
			ctx:          hoCtx,
			xnConn:       conn,
			targetDlTeid: targetDlTeid,
			ranUeNgapId:  -1,
			release:      hoCtx.ReleaseSecondary,
		})
		xnHandoverReply(g, conn, hoCtx.Imsi, XnHandoverAckMsg{
			Accepted:     true,
			Deferred:     true,
			TargetCpIp:   g.ranControlPlaneIp,
			TargetCpPort: g.ranControlPlanePort,
			TargetDpIp:   g.ranDataPlaneIp,
			TargetDpPort: g.ranDataPlanePort,
		})
		g.XnLog.Infoln("XN Handover Request prepared (deferred: awaiting UE re-anchor)")
		return
	}

	ackChan := make(chan pathSwitchAckResult, 1)
	g.pathSwitchAckChans.Store(ranUeNgapId, ackChan)
	defer g.pathSwitchAckChans.Delete(ranUeNgapId)

	psRaw, err := g.buildPathSwitchRequestWithDC(
		true,
		ranUeNgapId, hoCtx.AmfUeNgapId, hoCtx.PduSessionId,
		targetDlTeid, secondaryDlTeid, hoCtx.SecondaryN3Ip)
	if err != nil {
		g.XnLog.Errorf("Error build PathSwitchRequest: %v", err)
		xnHandoverReply(g, conn, hoCtx.Imsi, XnHandoverAckMsg{Accepted: false, Reason: err.Error()})
		return
	}

	if _, err := g.n2Conn.Write(psRaw); err != nil {
		g.XnLog.Errorf("Error send PathSwitchRequest to AMF: %v", err)
		xnHandoverReply(g, conn, hoCtx.Imsi, XnHandoverAckMsg{Accepted: false, Reason: err.Error()})
		return
	}
	g.NgapLog.Infoln("Sent PathSwitchRequest (NR-DC) to AMF")

	var ack pathSwitchAckResult
	select {
	case ack = <-ackChan:
	case <-time.After(5 * time.Second):
		ack.err = fmt.Errorf("timeout waiting for PathSwitchRequestAcknowledge")
	}
	if ack.err != nil {
		g.XnLog.Errorf("Path switch failed: %v", ack.err)
		xnHandoverReply(g, conn, hoCtx.Imsi, XnHandoverAckMsg{Accepted: false, Reason: ack.err.Error()})
		return
	}

	// Keep the context for the UE's control-plane re-attach.
	g.pendingHandover.Store(hoCtx.Imsi, &pendingHandoverEntry{
		ctx:          hoCtx,
		targetDlTeid: targetDlTeid,
		ranUeNgapId:  ranUeNgapId,
	})

	xnHandoverReply(g, conn, hoCtx.Imsi, XnHandoverAckMsg{
		Accepted:      true,
		TargetCpIp:    g.ranControlPlaneIp,
		TargetCpPort:  g.ranControlPlanePort,
		TargetDpIp:    g.ranDataPlaneIp,
		TargetDpPort:  g.ranDataPlanePort,
		UlPrimaryTeid: hex.EncodeToString(ack.ulPrimaryTeid),
		UlDcTeid:      hex.EncodeToString(ack.ulDcTeid),
	})
	g.XnLog.Infoln("XN Handover Request completed (path switched)")
}

func xnHandoverReply(g *Gnb, conn net.Conn, imsi string, ack XnHandoverAckMsg) {
	payload, err := json.Marshal(ack)
	if err != nil {
		g.XnLog.Errorf("Error marshal handover ack: %v", err)
		return
	}
	pdu := NewTypedXnPdu(XnTypeHandoverAck, imsi, payload)
	raw, err := pdu.Marshal()
	if err != nil {
		g.XnLog.Errorf("Error marshal handover ack xn pdu: %v", err)
		return
	}
	if _, err := conn.Write(raw); err != nil {
		g.XnLog.Errorf("Error send handover ack: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Source side: trigger + Xn transfer (MN -> SN role swap)
// ---------------------------------------------------------------------------

type ConsoleGnbUeHandoverRequest struct {
	Imsi             string `json:"imsi" binding:"required"`
	PduSessionId     int64  `json:"pduSessionId"`
	TargetXn         string `json:"targetXn,omitempty"`
	ReleaseSecondary bool   `json:"releaseSecondary,omitempty"`
	// TargetN3iwf (v2): role swap to the in-core N3IWF through the AMF (no Xn).
	TargetN3iwf bool `json:"targetN3iwf,omitempty"`
	// SnBridge (experiment): carry the MN DL on the SN leg during a gNB->gNB
	// MN handover (see snbridge.go).
	SnBridge bool `json:"snBridge,omitempty"`
	// UpfBuffer (experiment): hold the MN DL at the UPF during a gNB->gNB MN
	// handover; it drains to the target after the PathSwitch.
	UpfBuffer bool `json:"upfBuffer,omitempty"`
	// UeMbb: UE make-before-break (see uembb.go).
	UeMbb bool `json:"ueMbb,omitempty"`
	// HoHint (experiment, hohint.go): the UE tells its transport (MPQUIC path
	// status) about the handover.
	HoHint bool `json:"hoHint,omitempty"`
	// HoNoticeMs (experiment): send a CHO notice this many ms before the
	// execution; absent = no notice.
	HoNoticeMs *int `json:"hoNoticeMs,omitempty"`
	// UeInterruptMs (experiment): emulated radio interruption at the UE.
	UeInterruptMs int `json:"ueInterruptMs,omitempty"`
	// UeReconfWithSync (experiment, radioaccess.go): emulate the UE's access
	// to the target cell (SSB sync, PRACH occasions, RAR) instead of a fixed
	// interruption.
	UeReconfWithSync *ueReconfWithSync `json:"ueReconfWithSync,omitempty"`
}

type ConsoleGnbUeHandoverResponse struct {
	Message       string `json:"message"`
	UlPrimaryTeid string `json:"ulPrimaryTeid,omitempty"`
	UlDcTeid      string `json:"ulDcTeid,omitempty"`
}

func (g *Gnb) handleConsoleGnbUeHandover(c *gin.Context) {
	var request ConsoleGnbUeHandoverRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		g.ApiLog.Warnf("Error bind console gnb ue handover request: %v", err)
		c.JSON(http.StatusBadRequest, ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("Error bind console gnb ue handover request: %v", err),
		})
		return
	}
	if request.PduSessionId == 0 {
		request.PduSessionId = int64(constant.PDU_SESSION_ID)
	}
	targetXnIp, targetXnPort := "", 0
	if request.TargetXn != "" {
		host, portStr, err := net.SplitHostPort(request.TargetXn)
		if err != nil {
			c.JSON(http.StatusBadRequest, ConsoleGnbUeHandoverResponse{
				Message: fmt.Sprintf("Invalid targetXn %q: %v", request.TargetXn, err),
			})
			return
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			c.JSON(http.StatusBadRequest, ConsoleGnbUeHandoverResponse{
				Message: fmt.Sprintf("Invalid targetXn port %q: %v", portStr, err),
			})
			return
		}
		targetXnIp, targetXnPort = host, port
	}

	var ranUe *RanUe
	g.ranUeConns.Range(func(key, value any) bool {
		if value.(*RanUe).GetMobileIdentityIMSI() == request.Imsi {
			ranUe = value.(*RanUe)
		}
		return true
	})
	if ranUe == nil {
		g.ApiLog.Warnf("UE %s not found", request.Imsi)
		c.JSON(http.StatusNotFound, ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("UE %s not found", request.Imsi),
		})
		return
	}

	var ack *XnHandoverAckMsg
	var err error
	if request.TargetN3iwf {
		ack, err = g.processSwapToN3iwfViaAmf(ranUe, request.PduSessionId, request.ReleaseSecondary)
	} else {
		hint := hoHintOpts{Hint: request.HoHint, NoticeMs: -1, InterruptMs: request.UeInterruptMs, Radio: request.UeReconfWithSync}
		if request.HoNoticeMs != nil && *request.HoNoticeMs >= 0 {
			hint.NoticeMs = *request.HoNoticeMs
		}
		if hint.InterruptMs < 0 {
			hint.InterruptMs = 0
		}
		ack, err = g.processMnToSnHandover(ranUe, request.PduSessionId, targetXnIp, targetXnPort, request.ReleaseSecondary, request.SnBridge, request.UpfBuffer, request.UeMbb, hint)
	}
	if err != nil {
		g.ApiLog.Errorf("Error process handover: %v", err)
		c.JSON(http.StatusInternalServerError, ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("Error process handover: %v", err),
		})
		return
	}

	msgText := fmt.Sprintf("UE %s handover success", request.Imsi)
	if request.TargetN3iwf {
		msgText = fmt.Sprintf("UE %s handover command sent (target: N3IWF via the AMF)", request.Imsi)
	}
	c.JSON(http.StatusOK, ConsoleGnbUeHandoverResponse{
		Message:       msgText,
		UlPrimaryTeid: ack.UlPrimaryTeid,
		UlDcTeid:      ack.UlDcTeid,
	})
}

// processMnToSnHandover transfers the UE context to the Xn peer (the current
// secondary), which performs the path switch and becomes the new master.
// This gNB keeps serving its leg, now as the secondary.
func (g *Gnb) processMnToSnHandover(ranUe *RanUe, pduSessionId int64, targetXnIp string, targetXnPort int, releaseSecondary bool, snBridge bool, upfBuffer bool, ueMbb bool, hint hoHintOpts) (ret *XnHandoverAckMsg, retErr error) {
	if targetXnIp == "" {
		targetXnIp = g.xnInterface.xnDialIp
		targetXnPort = g.xnInterface.xnDialPort
	}
	g.XnLog.Infof("Processing handover for UE %s to Xn target %s:%d",
		ranUe.GetMobileIdentityIMSI(), targetXnIp, targetXnPort)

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

	xnConn, err := util.TcpDialWithOptionalLocalAddress(targetXnIp, targetXnPort, "")
	if err != nil {
		return nil, fmt.Errorf("dial xn: %v", err)
	}
	defer func() {
		if err := xnConn.Close(); err != nil {
			g.XnLog.Warnf("Error close xn connection: %v", err)
		}
	}()

	pdu := NewTypedXnPdu(XnTypeHandoverRequest, hoCtx.Imsi, payload)
	raw, err := pdu.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal xn pdu: %v", err)
	}
	if _, err := xnConn.Write(raw); err != nil {
		return nil, fmt.Errorf("send handover request to xn: %v", err)
	}
	g.XnLog.Debugln("Sent XN Handover Request")

	if err := xnConn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, fmt.Errorf("set read deadline: %v", err)
	}
	buffer := make([]byte, 4096)
	n, err := xnConn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("read handover ack from xn: %v", err)
	}

	ackPdu := &XnPdu{}
	if err := ackPdu.Unmarshal(buffer[:n]); err != nil {
		return nil, fmt.Errorf("unmarshal handover ack xn pdu: %v", err)
	}
	if ackPdu.Type != XnTypeHandoverAck {
		return nil, fmt.Errorf("unexpected xn pdu type %d in handover ack", ackPdu.Type)
	}
	var ack XnHandoverAckMsg
	if err := json.Unmarshal(ackPdu.Data, &ack); err != nil {
		return nil, fmt.Errorf("unmarshal handover ack: %v", err)
	}
	if !ack.Accepted {
		return nil, fmt.Errorf("handover rejected by target: %s", ack.Reason)
	}

	if !ack.Deferred {
		g.XnLog.Infof("Handover complete: this gNB is now the secondary for UE %s "+
			"(UL primary TEID %s, UL DC TEID %s)", hoCtx.Imsi, ack.UlPrimaryTeid, ack.UlDcTeid)
		return &ack, nil
	}

	// CHO notice (experiment): the target is prepared; tell the UE now and
	// execute noticeMs later.
	if !ack.TargetN3iwf && hint.NoticeMs >= 0 {
		if err := g.sendHandoverNotice(ranUe, &ack, hint); err != nil {
			return nil, err
		}
	}

	// Deferred (MN->MN') flow: push the re-anchor command to the UE over N1,
	// then wait on the same Xn connection for the target's completion notice
	// (the target sends its PathSwitchRequest only after the UE attaches).
	// SN bridge (experiment): MN DL moves to the SN leg before the UE leaves.
	bridged := false
	if snBridge && !ack.TargetN3iwf {
		bridged = g.startSnBridge(ranUe, pduSessionId)
		if bridged {
			defer func() {
				if retErr != nil {
					g.abortSnBridge(ranUe, pduSessionId)
				}
			}()
		}
	}
	// UPF buffer (experiment): the UPF holds the MN DL while the UE moves.
	// The UE needs nothing: its flows stay on the MN leg.
	held := bridged
	holdTried := bridged
	if upfBuffer && !snBridge && !ack.TargetN3iwf {
		holdTried = true
		if g.startMnDlHold(ranUe, pduSessionId, holdUpfBuffer) {
			held = true
			defer func() {
				if retErr != nil {
					g.abortMnDlHold(ranUe, pduSessionId, holdUpfBuffer)
				}
			}()
		}
	}
	// No Xn data forwarding toward an N3IWF target: the N3IWF's DL already
	// reaches the UE over its IPsec leg, and the old master keeps serving
	// its own DL (DC leg) until the release.
	var fwdConn net.Conn
	fwdErr := fmt.Errorf("no data forwarding toward an N3IWF target")
	if !ack.TargetN3iwf {
		fwdConn, fwdErr = util.TcpDialWithOptionalLocalAddress(targetXnIp, targetXnPort, "")
	}
	if fwdErr != nil {
		g.XnLog.Warnf("Could not open forwarding conn (continuing without): %v", fwdErr)
	} else {
		primer := NewTypedXnPdu(XnTypeForward, hoCtx.Imsi, []byte{})
		if raw, mErr := primer.Marshal(); mErr == nil {
			if _, wErr := fwdConn.Write(raw); wErr == nil {
				ranUe.StartForwarding(fwdConn)
				g.XnLog.Infof("Data forwarding to target started for UE %s", hoCtx.Imsi)
				defer func() {
					if fc := ranUe.ForwardConn(); fc != nil {
						ranUe.StopForwarding()
						if cerr := fc.Close(); cerr != nil {
							g.XnLog.Debugf("Close forwarding conn: %v", cerr)
						}
					}
				}()
			}
		}
	}

	// Built after the forwarding setup: whether the end marker goes out at
	// the command depends on it. A hold End Marker that came after
	// startMnDlHold gave up counts too.
	mbb := ueMbb && !ack.TargetN3iwf
	holdEm := held || (holdTried && ranUe.endMarkerSeen.Load())
	targetJson, err := json.Marshal(ueHandoverTarget{
		CpIp:           ack.TargetCpIp,
		CpPort:         ack.TargetCpPort,
		DpIp:           ack.TargetDpIp,
		DpPort:         ack.TargetDpPort,
		N3iwf:          ack.TargetN3iwf,
		KeepSecondary:  ack.TargetN3iwf && !releaseSecondary,
		SnBridge:       bridged,
		DpEndMarker:    mbb,
		DpEndAtCommand: mbb && (holdEm || ranUe.ForwardConn() != nil),
		TransportHint:  hint.Hint && !ack.TargetN3iwf,
		InterruptMs:    hint.InterruptMs,
		ReconfWithSync: hint.Radio.forCell(ack.TargetCpIp, ack.TargetCpPort),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal ue handover target: %v", err)
	}
	keepSecondary := ack.TargetN3iwf && !releaseSecondary
	ranUe.handedOver = !keepSecondary
	if _, err := ranUe.GetN1Conn().Write(append([]byte(constant.UE_HANDOVER_COMMAND+" "), targetJson...)); err != nil {
		ranUe.handedOver = false
		return nil, fmt.Errorf("send handover command to UE: %v", err)
	}
	g.RanLog.Infof("Sent handover command to UE %s (target %s:%d)", hoCtx.Imsi, ack.TargetCpIp, ack.TargetCpPort)
	if mbb {
		gen := g.armUeDpEndMarker(ranUe, holdEm)
		defer func() {
			if retErr != nil {
				g.disarmUeDpEndMarker(ranUe, gen)
			}
		}()
	}

	if err := xnConn.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return nil, fmt.Errorf("set read deadline: %v", err)
	}
	n, err = xnConn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("read handover complete from xn: %v", err)
	}
	completePdu := &XnPdu{}
	if err := completePdu.Unmarshal(buffer[:n]); err != nil {
		return nil, fmt.Errorf("unmarshal handover complete xn pdu: %v", err)
	}
	if completePdu.Type != XnTypeHandoverComplete {
		return nil, fmt.Errorf("unexpected xn pdu type %d in handover complete", completePdu.Type)
	}
	var complete XnHandoverAckMsg
	if err := json.Unmarshal(completePdu.Data, &complete); err != nil {
		return nil, fmt.Errorf("unmarshal handover complete: %v", err)
	}
	if !complete.Accepted {
		return nil, fmt.Errorf("handover failed at target: %s", complete.Reason)
	}

	// Quiescence drain (on old-MN, the forwarding node): the new master has
	// completed the DC release (step 8) by the time it sends the completion,
	// so the UPF has stopped routing new DL to old-MN's leg. Keep forwarding
	// until this node's own leg is quiescent - no forwarded DL for a short
	// quiet-period, i.e. the in-flight queue has drained - so late packets are
	// forwarded rather than dropped when we return and the deferred
	// StopForwarding fires. Bounded by a safety cap. This runs where the
	// activity timestamp actually lives (this RanUe, this process).
	if ranUe.ForwardConn() != nil {
		const quietPeriod = 5 * time.Millisecond
		const drainCap = 500 * time.Millisecond

		// Measure quiet time from the moment draining STARTS (now), not from the
		// last packet's age: a packet already in flight toward old-MN when
		// completion arrived has not been recorded yet, so prior inactivity must
		// not count. Reset the quiet window whenever NEW activity is observed
		// (the timestamp changes). No-traffic case exits after one quietPeriod.
		drainStart := time.Now()
		quietSince := drainStart
		lastSeen := ranUe.LastForwardNano()
		for {
			current := ranUe.LastForwardNano()
			if current != lastSeen {
				lastSeen = current
				quietSince = time.Now()
			}
			if time.Since(quietSince) >= quietPeriod {
				break // quietPeriod of silence since we started watching: drained
			}
			if time.Since(drainStart) >= drainCap {
				g.XnLog.Warnf("Forward drain cap reached for UE %s", hoCtx.Imsi)
				break
			}
			time.Sleep(500 * time.Microsecond)
		}
		g.XnLog.Infof("Forward drain complete for UE %s (leg quiescent)", hoCtx.Imsi)
	}

	if keepSecondary {
		// Swap to the N3IWF without release: this gNB is the SN now. Use the
		// DC UL TEID the core assigned to the secondary leg.
		if t, derr := hex.DecodeString(complete.UlDcTeid); derr == nil && len(t) == 4 {
			ranUe.SetUlTeid(t)
		}
		// No longer the master: the UE's N1 lives on the N3IWF; when the
		// secondary is released the UE closes this connection (lifecycle EOF).
		ranUe.handedOver = true
		g.XnLog.Infof("Role swap complete: the N3IWF is the master for UE %s; this gNB stays the secondary "+
			"(UL DC TEID %s)", hoCtx.Imsi, complete.UlDcTeid)
		return &complete, nil
	}
	g.XnLog.Infof("Handover complete: UE %s moved to new master (UL primary TEID %s); "+
		"this gNB no longer serves it", hoCtx.Imsi, complete.UlPrimaryTeid)
	return &complete, nil
}

// pathSwitchRequestFailureProcessor delivers the AMF's rejection to the
// waiting handover flow immediately instead of burning the ack timeout.
func (d *ngapDispatcher) pathSwitchRequestFailureProcessor(g *Gnb, msg *message.PathSwitchRequestFailure) {
	if msg.RANUENGAPID == nil {
		g.NgapLog.Warnln("PathSwitchRequestFailure without RAN UE NGAP ID")
		return
	}
	g.deliverPathSwitchAck(msg.RANUENGAPID, pathSwitchAckResult{
		err: fmt.Errorf("PathSwitchRequestFailure from AMF"),
	})
}

// completePendingHandover runs on the target after the UE has re-anchored
// its control plane here (MN->MN' deferred flow): send the PathSwitchRequest
// (no DC extension - the SN leg must stay byte-identical at the SMF), await
// the Ack, then notify the source over the held Xn connection.
func (g *Gnb) completePendingHandover(imsi string, ranUe *RanUe) error {
	entryValue, exists := g.pendingHandover.Load(imsi)
	if !exists {
		return fmt.Errorf("no pending handover for %s", imsi)
	}
	g.pendingHandover.Delete(imsi)
	entry := entryValue.(*pendingHandoverEntry)

	ackChan := make(chan pathSwitchAckResult, 1)
	g.pathSwitchAckChans.Store(ranUe.GetRanUeId(), ackChan)
	defer g.pathSwitchAckChans.Delete(ranUe.GetRanUeId())

	// Swap-with-release: the DC FAR currently points at the old master's
	// leg, which is about to disappear. The SMF has no DC-removal path
	// The SMF has no DC-removal path in HandlePDUSessionResourceModify
	// IndicationTransfer, so release is a two-phase serve-then-switch: the
	// PathSwitch keeps old-MN's leg serving (DC ext = old-MN, below), then a
	// modify indication removes it (step 8). old-MN forwards DL across the
	// window (step 6).
	includeDcExt := false
	var secondaryDlTeid []byte
	secondaryN3Ip := ""
	if entry.ctx.SourceN3iwf {
		// Role swap back from an N3IWF master (v2): one PathSwitchRequest,
		// primary DL -> this gNB, DC ext = the N3IWF leg. The SMF activates DC
		// in the same step, so no flow moves to this gNB first.
		if t, derr := hex.DecodeString(entry.ctx.SecondaryDlTeid); derr == nil {
			secondaryDlTeid = t
		}
		secondaryN3Ip = entry.ctx.SecondaryN3Ip
		includeDcExt = len(secondaryDlTeid) == 4 && secondaryN3Ip != ""
		g.XnLog.Infof("Role swap back from N3IWF: primary DL -> this gNB, DC ext = N3IWF leg %s@%s",
			entry.ctx.SecondaryDlTeid, entry.ctx.SecondaryN3Ip)
	} else if entry.release {
		// Option B (3GPP TS 37.340 §10.4.2 fig 10.4.2-1): do NOT collapse the
		// DL onto this gNB at the PathSwitch. Instead keep the released node's
		// leg (old-MN) serving DL by carrying it UNCHANGED in the DC ext, so
		// the UPF keeps hash-splitting. old-MN keeps receiving DL and forwards
		// it to us (step 6) across the serving window; the release indication
		// (step 8, below) is what finally removes old-MN's leg. This gives a
		// real serve-then-switch window matching the standard, rather than an
		// early collapse.
		if t, derr := hex.DecodeString(entry.ctx.SecondaryDlTeid); derr == nil {
			secondaryDlTeid = t
		}
		secondaryN3Ip = entry.ctx.SecondaryN3Ip
		includeDcExt = true
		g.XnLog.Infof("Release mode (serve-then-switch): keeping old-MN leg %s@%s serving; "+
			"forwarding covers the window until DC release",
			entry.ctx.SecondaryDlTeid, secondaryN3Ip)
	}
	psRaw, err := g.buildPathSwitchRequestWithDC(
		includeDcExt,
		ranUe.GetRanUeId(), entry.ctx.AmfUeNgapId, entry.ctx.PduSessionId,
		ranUe.GetDlTeid(), secondaryDlTeid, secondaryN3Ip)
	if err != nil {
		g.notifyHandoverComplete(entry, imsi, XnHandoverAckMsg{Accepted: false, Reason: err.Error()})
		return fmt.Errorf("build PathSwitchRequest: %v", err)
	}
	if _, err := g.n2Conn.Write(psRaw); err != nil {
		g.notifyHandoverComplete(entry, imsi, XnHandoverAckMsg{Accepted: false, Reason: err.Error()})
		return fmt.Errorf("send PathSwitchRequest: %v", err)
	}
	if entry.release {
		g.NgapLog.Infoln("Sent PathSwitchRequest (release: DC ext = old-MN leg kept serving) to AMF")
	} else {
		g.NgapLog.Infoln("Sent PathSwitchRequest (MN->MN', no DC ext) to AMF")
	}

	var ack pathSwitchAckResult
	select {
	case ack = <-ackChan:
	case <-time.After(5 * time.Second):
		ack.err = fmt.Errorf("timeout waiting for PathSwitchRequestAcknowledge")
	}
	if ack.err != nil {
		g.notifyHandoverComplete(entry, imsi, XnHandoverAckMsg{Accepted: false, Reason: ack.err.Error()})
		return fmt.Errorf("path switch failed: %v", ack.err)
	}

	if len(ack.ulPrimaryTeid) > 0 {
		ranUe.SetUlTeid(ack.ulPrimaryTeid)
	}
	if !entry.ctx.SourceN3iwf && !entry.release {
		// The core now sends the MN DL here: tell the UE in-band (its
		// transport may resume the MN path, see hohint.go).
		g.sendUeDpPathSwitched(ranUe)
	}

	if entry.ctx.SourceN3iwf {
		if includeDcExt {
			ranUe.ActivateNrdc()
		}
		g.notifyHandoverComplete(entry, imsi, XnHandoverAckMsg{
			Accepted:      true,
			UlPrimaryTeid: hex.EncodeToString(ack.ulPrimaryTeid),
			UlDcTeid:      hex.EncodeToString(ack.ulDcTeid),
		})
		g.XnLog.Infof("Role swap back complete: this gNB is now the master for UE %s, the N3IWF is the secondary", imsi)
		return nil
	}

	if entry.release {
		// PathSwitch is acknowledged: primary DL is now at this gNB (old-SN),
		// and old-MN's leg is STILL serving via the DC ext (UPF hash-splits).
		// old-MN keeps receiving DL and forwarding it to us (step 6); it is
		// still blocked on the handover-complete read, so its forwarding
		// stays active until we send the completion below.
		g.xnUeConns.Range(func(key, _ any) bool {
			if xnUe, ok := key.(*XnUe); ok && xnUe.GetIMSI() == imsi {
				g.xnUeConns.Delete(key)
				return false
			}
			return true
		})
		// No artificial serving window: the UE has already re-anchored to the
		// new master (the ready-barrier completed before this PathSwitch), so
		// old-MN is no longer serving the UE - it only still receives DL
		// because its FAR is not yet removed. Request the release (step 8)
		// immediately; forwarding then covers exactly the in-flight DL until
		// old-MN's leg goes quiescent. No wall-clock guess.
		// Step 8 immediately: no artificial serving window (the UE already
		// re-anchored before this PathSwitch, so old-MN is not serving the UE;
		// its leg only exists until the FAR is removed). The quiescence DRAIN
		// happens on old-MN (the node that actually forwards and holds the
		// activity timestamp) between it receiving the handover-complete and
		// stopping forwarding - NOT here on the new master, which has a
		// different RanUe in a different process.
		g.XnLog.Infof("Path switched for UE %s; requesting DC release (step 8)", imsi)
		relErr := g.sendDcReleaseIndication(ranUe)
		// The MN DL now reaches the UE only through this gNB (or, if the release
		// failed, partly still through old-MN's forwarding): either way the
		// UE's transport may resume the MN path.
		g.sendUeDpPathSwitched(ranUe)

		if relErr != nil {
			g.XnLog.Warnf("DC release at core failed for UE %s (%v); DC remains (old-MN leg still active)", imsi, relErr)
			if _, werr := ranUe.GetN1Conn().Write([]byte(constant.UE_TUNNEL_UPDATE)); werr != nil {
				g.RanLog.Warnf("Error sending tunnel update (dc teardown) to UE %s: %v", imsi, werr)
			}
			ranUe.DeactivateNrdc()
		} else {
			g.XnLog.Infof("Secondary fully released for UE %s: old-MN leg removed at the core, single tunnel remains", imsi)
		}
	}

	g.notifyHandoverComplete(entry, imsi, XnHandoverAckMsg{
		Accepted:      true,
		UlPrimaryTeid: hex.EncodeToString(ack.ulPrimaryTeid),
		UlDcTeid:      hex.EncodeToString(ack.ulDcTeid),
	})
	g.XnLog.Infof("Handover complete: this gNB is now the master for UE %s (path switched)", imsi)
	return nil
}

func (g *Gnb) notifyHandoverComplete(entry *pendingHandoverEntry, imsi string, msg XnHandoverAckMsg) {
	if entry.xnConn == nil {
		// Prepared through the AMF (v2): the AMF's PathSwitch handling
		// releases the source; there is no Xn connection to answer on.
		if !msg.Accepted {
			g.XnLog.Errorf("Handover of UE %s (prepared through the AMF) failed: %s", imsi, msg.Reason)
		}
		return
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		g.XnLog.Errorf("Error marshal handover complete: %v", err)
		return
	}
	pdu := NewTypedXnPdu(XnTypeHandoverComplete, imsi, payload)
	raw, err := pdu.Marshal()
	if err != nil {
		g.XnLog.Errorf("Error marshal handover complete xn pdu: %v", err)
		return
	}
	if _, err := entry.xnConn.Write(raw); err != nil {
		g.XnLog.Errorf("Error send handover complete to source: %v", err)
	}
	if err := entry.xnConn.Close(); err != nil {
		g.XnLog.Debugf("Close xn connection after handover complete: %v", err)
	}
}

// processHandoverAttach adopts a UE whose control plane just re-anchored to
// this gNB via UE_HANDOVER_ATTACH (deferred MN->MN' flow). The accept loop
// has already allocated this connection's RanUe and stored it in ranUeConns,
// so NGAP downlink for the new RAN UE NGAP ID routes here automatically.
func (g *Gnb) processHandoverAttach(ranUe *RanUe, imsi string) error {
	g.RanLog.Infof("Processing handover attach for UE %s", imsi)

	entryValue, exists := g.pendingHandover.Load(imsi)
	if !exists {
		return fmt.Errorf("no pending handover for %s", imsi)
	}
	entry := entryValue.(*pendingHandoverEntry)

	ranUe.imsiOverride = imsi
	ranUe.SetAmfUeId(entry.ctx.AmfUeNgapId)
	if ulTeid, err := hex.DecodeString(entry.ctx.UlTeid); err == nil && len(ulTeid) > 0 {
		ranUe.SetUlTeid(ulTeid)
	}
	ranUe.SetDlTeid(entry.targetDlTeid)
	if !entry.ctx.SourceN3iwf {
		ranUe.ActivateNrdc()
	}
	// From an N3IWF master the NR-DC leg is re-added after the path switch
	// (completePendingHandover); the Modify Confirm then activates NR-DC.

	g.dlTeidToUe.Store(hex.EncodeToString(ranUe.GetDlTeid()), ranUe)
	g.imsiTodlTeidAndUeType.Store(imsi, dlTeidAndUeType{
		dlTeid: ranUe.GetDlTeid(),
		ueType: constant.UE_TYPE_RAN,
	})
	g.RanLog.Infof("Adopted UE %s (RAN UE NGAP ID %d, DL TEID %s)",
		imsi, ranUe.GetRanUeId(), hex.EncodeToString(ranUe.GetDlTeid()))

	// Barrier: wait until the UE's data-plane initial packet has been
	// processed (dataPlaneAddress wired) before telling the UE it may swap
	// its connections. Until the swap, uplink keeps flowing through the old
	// master; downlink only flips at the PathSwitchRequest below, which we
	// send after the barrier - so neither direction hits an unwired map.
	deadline := time.Now().Add(3 * time.Second)
	for ranUe.GetDataPlaneAddress() == nil {
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for UE %s data plane initial packet", imsi)
		}
		time.Sleep(500 * time.Microsecond)
	}
	if _, err := ranUe.GetN1Conn().Write([]byte(constant.UE_HANDOVER_READY)); err != nil {
		return fmt.Errorf("send handover ready to UE: %v", err)
	}
	g.RanLog.Infof("UE %s data plane wired; sent handover ready", imsi)

	return g.completePendingHandover(imsi, ranUe)
}

// sendDcAddIndication adds an existing leg (dcTeid@dcN3Ip, e.g. the N3IWF's)
// as the NR-DC secondary of this master's session: a PDU Session Resource
// Modify Indication whose transfer carries this gNB's own DL tunnel plus the
// AdditionalDLQosFlowPerTNLInformation of the secondary. The AMF forwards it
// to the SMF (no N3IWF SN-Add: the DC leg is already present), which
// activates the DC tunnel and confirms with its UL TEID.
func (g *Gnb) sendDcAddIndication(ranUe *RanUe, dcTeid []byte, dcN3Ip string) ([]byte, error) {
	transfer := buildPDUSessionResourceModifyIndicationTransfer(ranUe.GetDlTeid(), g.ranN3Ip, 1)
	transfer.AdditionalDLQosFlowPerTNLInformation = &ie.QosFlowPerTNLInformationList{
		List: []ie.QosFlowPerTNLInformationItem{buildDCQosFlowPerTNLInformationItem(dcTeid, dcN3Ip)},
	}
	raw, err := ie.MarshalBinary(&transfer)
	if err != nil {
		return nil, fmt.Errorf("marshal modify indication transfer: %v", err)
	}
	indication, err := getPDUSessionResourceModifyIndication(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), constant.PDU_SESSION_ID, raw)
	if err != nil {
		return nil, fmt.Errorf("build modify indication: %v", err)
	}
	if _, err := g.n2Conn.Write(indication); err != nil {
		return nil, fmt.Errorf("send modify indication: %v", err)
	}
	g.NgapLog.Infof("Sent PDU Session Resource Modify Indication (DC add %s@%s) to AMF",
		hex.EncodeToString(dcTeid), dcN3Ip)
	select {
	case <-ranUe.GetPduSessionModifyIndicationCompleteChan():
	case <-time.After(5 * time.Second):
		return nil, fmt.Errorf("timeout waiting for PDU Session Resource Modify Confirm")
	}
	if len(ranUe.lastModCfmUlTeid) != 4 {
		return nil, fmt.Errorf("modify confirm without a UL tunnel")
	}
	return ranUe.lastModCfmUlTeid, nil
}
