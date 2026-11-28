package gnb

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/nas/ie"
)

type RanUeNgapIdGenerator struct {
	usedRanUeIds sync.Map
	mtx          sync.Mutex
}

func NewRanUeNgapIdGenerator() *RanUeNgapIdGenerator {
	return &RanUeNgapIdGenerator{
		usedRanUeIds: sync.Map{},
		mtx:          sync.Mutex{},
	}
}

func (g *RanUeNgapIdGenerator) AllocateRanUeId() int64 {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	for i := 1; i <= 65535; i++ {
		if _, exists := g.usedRanUeIds.Load(int64(i)); !exists {
			g.usedRanUeIds.Store(int64(i), true)
			return int64(i)
		}
	}

	return -1
}

func (g *RanUeNgapIdGenerator) ReleaseRanUeId(ranUeId int64) {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	g.usedRanUeIds.Delete(ranUeId)
}

type RanUe struct {
	amfUeNgapId int64
	ranUeNgapId int64

	mobileIdentity5GS *ie.MobileId5GS

	ulTeid []byte
	dlTeid []byte

	n1Conn           net.Conn
	dataPlaneAddress *net.UDPAddr

	pduSessionEstablishmentCompleteChan    chan struct{}
	ueContextReleaseCompleteChan           chan struct{}
	pduSessionModifyIndicationCompleteChan chan struct{}

	nrdcIndicator    bool
	nrdcIndicatorMtx sync.Mutex

	// Handover attach support: imsiOverride carries the identity for a UE
	// adopted via Xn handover (no registration ran on this gNB, so there is
	// no mobileIdentity5GS). firstN1Message buffers the first N1 frame read
	// by handleRanConnection's attach peek for normal registrations.
	imsiOverride   string
	firstN1Message []byte

	// handedOver marks that this UE was commanded to re-anchor to another
	// gNB; the subsequent N1 EOF is expected lifecycle, not an error.
	handedOver bool
	// endMarkerSeen: a GTP-U End Marker arrived for this UE's DL TEID.
	endMarkerSeen atomic.Bool
	// releasing: a graceful secondary release is running.
	releasing atomic.Bool

	// UE make-before-break (MN handover): dlMtx serialises the direct DL
	// write to the UE with the in-band data-plane end marker; dlEnded (under
	// dlMtx) = the end marker was sent, no more direct DL to this UE.
	// dlEndGen: generation of the current make-before-break handover (a
	// stale timer or a disarmed attempt cannot end the DL). dlEndOnEm: the
	// generation that sends the end marker at the UPF End Marker (0 = none).
	dlMtx     sync.Mutex
	dlEnded   bool
	dlEndGen  atomic.Uint64
	dlEndOnEm atomic.Uint64

	// lastModCfmUlTeid is the UL TEID carried by the last PDU Session Resource
	// Modify Confirm (the DC UL TEID after a DC-add indication). Written by the
	// NGAP dispatcher before it signals pduSessionModifyIndicationCompleteChan.
	lastModCfmUlTeid []byte

	// Data-forwarding baseline: while a handover is in flight the source
	// relays this UE's DL to the target over this Xn conn instead of dropping.
	forwardConn net.Conn
	forwardMtx  sync.Mutex
	// lastForwardNano: monotonic time (ns) of the most recent forwarded DL
	// packet, updated on the datapath. Lets the release drain until the leg
	// is quiescent instead of waiting a fixed wall-clock window.
	lastForwardNano int64

	// Dynamic-NRDC add targets (batch 4b): when set, the modify-indication
	// lane dials this Xn peer instead of the configured one, and the UE is
	// told to dial this data-plane endpoint for its dc leg.
	dcTargetXnIp   string
	dcTargetXnPort int
	dcTargetDpIp   string
	dcTargetDpPort int
}

func NewRanUe(n1Conn net.Conn, ranUeNgapIdGenerator *RanUeNgapIdGenerator) *RanUe {
	ranUeId := ranUeNgapIdGenerator.AllocateRanUeId()
	if ranUeId == -1 {
		panic("Failed to allocate ranUeId")
	}

	return &RanUe{
		amfUeNgapId: -1,
		ranUeNgapId: ranUeId,

		mobileIdentity5GS: &ie.MobileId5GS{},

		n1Conn: n1Conn,

		pduSessionEstablishmentCompleteChan:    make(chan struct{}),
		ueContextReleaseCompleteChan:           make(chan struct{}),
		pduSessionModifyIndicationCompleteChan: make(chan struct{}),

		nrdcIndicator:    false,
		nrdcIndicatorMtx: sync.Mutex{},
	}
}

func (r *RanUe) Release(ranUeNgapIdGenerator *RanUeNgapIdGenerator, teidGenerator *TeidGenerator) {
	ranUeNgapIdGenerator.ReleaseRanUeId(r.ranUeNgapId)
	teidGenerator.ReleaseTeid(r.dlTeid)
	close(r.pduSessionEstablishmentCompleteChan)
	close(r.ueContextReleaseCompleteChan)
	close(r.pduSessionModifyIndicationCompleteChan)
}

func (r *RanUe) GetAmfUeId() int64 {
	return r.amfUeNgapId
}

func (r *RanUe) GetRanUeId() int64 {
	return r.ranUeNgapId
}

func (r *RanUe) StartForwarding(conn net.Conn) {
	r.forwardMtx.Lock()
	r.forwardConn = conn
	r.forwardMtx.Unlock()
}

func (r *RanUe) ForwardConn() net.Conn {
	r.forwardMtx.Lock()
	defer r.forwardMtx.Unlock()
	return r.forwardConn
}

func (r *RanUe) MarkForwardActivity() {
	atomic.StoreInt64(&r.lastForwardNano, time.Now().UnixNano())
}

func (r *RanUe) LastForwardNano() int64 {
	return atomic.LoadInt64(&r.lastForwardNano)
}

func (r *RanUe) StopForwarding() {
	r.forwardMtx.Lock()
	r.forwardConn = nil
	r.forwardMtx.Unlock()
}

func (r *RanUe) GetMobileIdentityIMSI() string {
	if r.imsiOverride != "" {
		return r.imsiOverride
	}
	if r.mobileIdentity5GS == nil {
		return constant.UE_IMSI_PREFIX
	}
	suci := r.mobileIdentity5GS.IdStr()
	parts := strings.Split(suci, "-")
	if len(parts) < 8 {
		return constant.UE_IMSI_PREFIX
	}

	// suci-0-mcc-mnc-routingInd-protectionScheme-homeNetworkPKI-schemeOutput
	return fmt.Sprintf("%s%s%s%s", constant.UE_IMSI_PREFIX, parts[2], parts[3], parts[7])
}

func (r *RanUe) GetUlTeid() []byte {
	return r.ulTeid
}

func (r *RanUe) GetDlTeid() []byte {
	return r.dlTeid
}

func (r *RanUe) GetN1Conn() net.Conn {
	return r.n1Conn
}

func (r *RanUe) GetDataPlaneAddress() *net.UDPAddr {
	return r.dataPlaneAddress
}

func (r *RanUe) SetAmfUeId(amfUeId int64) {
	r.amfUeNgapId = amfUeId
}

func (r *RanUe) SetRanUeId(ranUeId int64) {
	r.ranUeNgapId = ranUeId
}

func (r *RanUe) SetMobileIdentity5GS(mobileIdentity5GS *ie.MobileId5GS) {
	r.mobileIdentity5GS = mobileIdentity5GS
}

func (r *RanUe) SetUlTeid(ulTeid []byte) {
	r.ulTeid = ulTeid
}

func (r *RanUe) SetDlTeid(dlTeid []byte) {
	r.dlTeid = dlTeid
}

func (r *RanUe) SetDataPlaneAddress(dataPlaneAddress *net.UDPAddr) {
	r.dataPlaneAddress = dataPlaneAddress
}

func (r *RanUe) GetPduSessionEstablishmentCompleteChan() chan struct{} {
	return r.pduSessionEstablishmentCompleteChan
}

func (r *RanUe) GetUeContextReleaseCompleteChan() chan struct{} {
	return r.ueContextReleaseCompleteChan
}

func (r *RanUe) GetPduSessionModifyIndicationCompleteChan() chan struct{} {
	return r.pduSessionModifyIndicationCompleteChan
}

func (r *RanUe) IsNrdcActivated() bool {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	return r.nrdcIndicator
}

func (r *RanUe) ActivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = true
}

func (r *RanUe) DeactivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = false
}
