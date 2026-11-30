package ue

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free-ran-ue/util"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/songgao/water"
)

type authentication struct {
	supi string

	kAmf   []uint8
	kN3iwf []uint8

	secCtx *message.SecCtx
}

type authenticationSubscription struct {
	authenticationMethod          models.Udr_DR_AuthMethod
	encPermanentKey               string
	encOpcKey                     string
	authenticationManagementField string
	sequenceNumber                string
}

type pduSession struct {
	dnn    string
	sNssai *models.Snssai
}

type pduSessionEstablishmentAccept struct {
	ueIp    string
	qosRule []uint8
	dnn     string
	sst     uint8
	sd      [3]uint8
}

type dcRanDataPlane struct {
	ip   string
	port int
}

type nrdc struct {
	enable bool
	dcRanDataPlane
	dcLocalDataPlaneIp string
	specifiedFlow      []string
	rwLock             sync.RWMutex
}

type Ue struct {
	// handoverInProgress: during a plain Xn handover the master bearer is
	// interrupted (break-before-make). The uplink writer drops master-bound
	// packets while this is set - modelling the Uu interruption - but keeps
	// running, so it resumes on the new socket after the swap and TCP can
	// retransmit the lost packets. It is NOT buffered/replayed.
	handoverInProgress bool
	handoverMtx        sync.Mutex

	// MN role swap with an N3IWF (see performHandover):
	// masterIsN3iwf: the UE's N1 runs over the relay TCP connection to the
	// N3IWF (inside the signalling IPsec SA) and its MN leg is the N3IWF
	// leg; ranDataPlaneConn is nil unless a gNB secondary is retained.
	// secondaryCp/secondaryDp: the old gNB master's connections, kept while it
	// serves as the secondary (swap without release).
	masterIsN3iwf bool
	secondaryCp   net.Conn
	secondaryDp   net.Conn
	// secondaryDrainStart: when the secondary started draining (v2 release)
	secondaryDrainStart time.Time
	// earlyDpEnd: a data-plane end marker that arrived while no secondary or
	// pending swap was registered (it can beat the UE's handling of the
	// N3IWF's "handover ready"); applied at the swap verdict if recent.
	earlyDpEnd     time.Time
	earlyDpEndConn net.Conn
	// hoDrain: make-before-break MN handover, the old master's data plane
	// being read until its end marker (under rwLock).
	hoDrain *hoDpDrain
	// hoHintActive: a transport hint "backup" was sent for the handover in
	// progress (hohint.go).
	hoHintMtx    sync.Mutex
	hoHintActive bool
	hoHintGen    uint64
	hoNoticeGen  uint64
	// hoSwitch: the handover in progress waits for the target's in-band
	// path-switched marker on this data plane (hohint.go).
	hoSwitch *hoSwitchWait
	// dpReaders: net.Conn -> *dpReadState of each running data-plane reader.
	dpReaders sync.Map
	// swapPending holds the old master's connections between "handover ready"
	// from the N3IWF and its "swap complete"/"swap failed" verdict.
	swapPending *pendingN3iwfSwap

	ranControlPlaneIp string
	ranDataPlaneIp    string
	localDataPlaneIp  string

	ranControlPlanePort int
	ranDataPlanePort    int

	ranControlPlaneConn net.Conn
	ranDataPlaneConn    net.Conn
	dcRanDataPlaneConn  net.Conn

	mcc  string
	mnc  string
	msin string

	authentication

	accessType models.AccessType
	authenticationSubscription

	pduSession

	nrdc

	ueTunnelDeviceName string
	ignoreSetupTunnel  bool
	ueTunnelDevice     *water.Interface

	readFromTun chan []byte
	readFromRan chan []byte

	pduSessionEstablishmentAccept

	*logger.UeLogger
}

func NewUe(config *model.UeConfig, logger *logger.UeLogger) *Ue {
	supi := config.Ue.PlmnId.Mcc + config.Ue.PlmnId.Mnc + config.Ue.Msin

	var integrityAlgorithm ie.AlgIntegrity
	if config.Ue.IntegrityAlgorithm.Nia0 {
		integrityAlgorithm = message.AlgIntegrity128NIA0
	} else if config.Ue.IntegrityAlgorithm.Nia1 {
		integrityAlgorithm = message.AlgIntegrity128NIA1
	} else if config.Ue.IntegrityAlgorithm.Nia2 {
		integrityAlgorithm = message.AlgIntegrity128NIA2
	} else if config.Ue.IntegrityAlgorithm.Nia3 {
		integrityAlgorithm = message.AlgIntegrity128NIA3
	}

	var cipheringAlgorithm ie.AlgCiphering
	if config.Ue.CipheringAlgorithm.Nea0 {
		cipheringAlgorithm = message.AlgCiphering128NEA0
	} else if config.Ue.CipheringAlgorithm.Nea1 {
		cipheringAlgorithm = message.AlgCiphering128NEA1
	} else if config.Ue.CipheringAlgorithm.Nea2 {
		cipheringAlgorithm = message.AlgCiphering128NEA2
	} else if config.Ue.CipheringAlgorithm.Nea3 {
		cipheringAlgorithm = message.AlgCiphering128NEA3
	}

	bearer := message.OnlyOneBearer
	switch models.AccessType(config.Ue.AccessType) {
	case models.AccessType_3_GPP_ACCESS:
		bearer = message.Bearer3GPP
	case models.AccessType_NON_3_GPP_ACCESS:
		bearer = message.BearerNon3GPP
	}

	sstInt, err := strconv.Atoi(config.Ue.PduSession.Snssai.Sst)
	if err != nil {
		logger.CfgLog.Errorf("Error converting sst to int: %v", err)
	}

	return &Ue{
		ranControlPlaneIp: config.Ue.RanControlPlaneIp,
		ranDataPlaneIp:    config.Ue.RanDataPlaneIp,
		localDataPlaneIp:  config.Ue.LocalDataPlaneIp,

		ranControlPlanePort: config.Ue.RanControlPlanePort,
		ranDataPlanePort:    config.Ue.RanDataPlanePort,

		mcc:  config.Ue.PlmnId.Mcc,
		mnc:  config.Ue.PlmnId.Mnc,
		msin: config.Ue.Msin,

		authentication: authentication{
			supi: supi,

			secCtx: &message.SecCtx{
				Side:          message.UESide,
				Bearer:        bearer,
				UplinkCount:   &message.Count{},
				DownlinkCount: &message.Count{},
				CipheringAlg:  cipheringAlgorithm,
				IntegrityAlg:  integrityAlgorithm,
			},
		},

		accessType: models.AccessType(config.Ue.AccessType),
		authenticationSubscription: authenticationSubscription{
			authenticationMethod:          models.Udr_DR_AuthMethod_5_G_AKA,
			encPermanentKey:               config.Ue.AuthenticationSubscription.EncPermanentKey,
			encOpcKey:                     config.Ue.AuthenticationSubscription.EncOpcKey,
			authenticationManagementField: config.Ue.AuthenticationSubscription.AuthenticationManagementField,
			sequenceNumber:                config.Ue.AuthenticationSubscription.SequenceNumber,
		},

		pduSession: pduSession{
			dnn: config.Ue.PduSession.Dnn,
			sNssai: &models.Snssai{
				Sst: int32(sstInt),
				Sd:  config.Ue.PduSession.Snssai.Sd,
			},
		},

		nrdc: nrdc{
			enable: config.Ue.Nrdc.Enable,
			dcRanDataPlane: dcRanDataPlane{
				ip:   config.Ue.Nrdc.DcRanDataPlane.Ip,
				port: config.Ue.Nrdc.DcRanDataPlane.Port,
			},
			dcLocalDataPlaneIp: config.Ue.Nrdc.DcLocalDataPlaneIp,
			specifiedFlow:      make([]string, 0),
			rwLock:             sync.RWMutex{},
		},

		ueTunnelDeviceName: config.Ue.UeTunnelDevice,
		ignoreSetupTunnel:  config.Ue.IgnoreSetupTunnel,

		UeLogger: logger,
	}
}

func (u *Ue) Start(ctx context.Context, wg *sync.WaitGroup) error {
	u.UeLog.Infof("Starting UE: imsi-%s", u.supi)

	if err := u.connectToRanControlPlane(); err != nil {
		u.UeLog.Errorf("Error connecting to RAN: %v", err)
		return err
	}

	if err := u.processUeRegistration(); err != nil {
		u.UeLog.Errorf("Error processing UE registration: %v", err)
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	if err := u.processPduSessionEstablishment(); err != nil {
		u.UeLog.Errorf("Error processing PDU session establishment: %v", err)
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	if err := u.connectToRanDataPlane(); err != nil {
		u.UeLog.Errorf("Error connecting to RAN data plane: %v", err)
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	if err := u.setupTunnelDevice(); err != nil {
		u.UeLog.Errorf("Error setting up tunnel device: %v", err)
		if err := u.ranDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	// wait for RAN message
	go u.waitForRanMessage(ctx, wg)

	// handle data plane
	go u.handleDataPlane(ctx, wg)

	u.UeLog.Infoln("UE started")
	return nil
}

func (u *Ue) Stop() {
	u.UeLog.Infof("Stopping UE: imsi-%s", u.supi)

	if err := u.processUeDeregistration(); err != nil {
		u.UeLog.Errorf("Error processing UE deregistration: %v", err)
	}

	if err := u.cleanUpTunnelDevice(); err != nil {
		u.UeLog.Errorf("Error cleaning up tunnel device: %v", err)
	}

	if u.ranDataPlaneConn != nil {
		if err := u.ranDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
	}
	u.closeSecondary()

	if u.isNrdcEnabled() {
		if err := u.dcRanDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing DC RAN connection: %v", err)
		}
	}

	if err := u.ranControlPlaneConn.Close(); err != nil {
		u.UeLog.Errorf("Error closing RAN connection: %v", err)
	}

	u.UeLog.Infoln("UE stopped")
}

func (u *Ue) connectToRanControlPlane() error {
	u.RanLog.Infoln("Connecting to RAN control plane")

	u.RanLog.Tracef("RAN control plane address: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)

	conn, err := util.TcpDialWithOptionalLocalAddress(u.ranControlPlaneIp, u.ranControlPlanePort, "")
	if err != nil {
		return err
	}

	u.RanLog.Debugln("Dial TCP to RAN control plane success")

	u.ranControlPlaneConn = conn

	u.RanLog.Infof("Connected to RAN control plane: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)
	return nil
}

func (u *Ue) connectToRanDataPlane() error {
	u.RanLog.Infoln("Connecting to RAN data plane")

	u.RanLog.Tracef("RAN data plane address: %s:%d", u.ranDataPlaneIp, u.ranDataPlanePort)

	conn, err := util.UdpDialWithOptionalLocalAddress(u.ranDataPlaneIp, u.ranDataPlanePort, u.localDataPlaneIp)
	if err != nil {
		return err
	}
	u.ranDataPlaneConn = conn
	u.RanLog.Debugln("Dial UDP to RAN data plane success")

	_, err = u.ranDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi))
	if err != nil {
		return fmt.Errorf("error send initial packet: %+v", err)
	}
	u.RanLog.Debugln("Sent initial packet to RAN data plane UDP server")

	if u.isNrdcEnabled() {
		conn, err := util.UdpDialWithOptionalLocalAddress(u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port, u.nrdc.dcLocalDataPlaneIp)
		if err != nil {
			return err
		}
		u.dcRanDataPlaneConn = conn
		u.RanLog.Debugln("Dial UDP to DC RAN data plane success")

		_, err = u.dcRanDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi))
		if err != nil {
			return fmt.Errorf("error send initial packet: %+v", err)
		}
		u.RanLog.Debugln("Sent initial packet to DC RAN data plane UDP server")
	}

	u.RanLog.Infof("Connected to RAN data plane: %s:%d", u.ranDataPlaneIp, u.ranDataPlanePort)
	return nil
}

func (u *Ue) processUeRegistration() error {
	u.RanLog.Infoln("Processing UE Registration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	ueSecurityCapability := buildUeSecurityCapability(u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	u.NasLog.Tracef("UE security capability: %+v", ueSecurityCapability)

	// send ue registration request
	registrationRequest, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Get UE %s registration request: %+v", u.supi, registrationRequest)

	n, err := u.ranControlPlaneConn.Write(registrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE %s registration request", n, u.supi)
	u.NasLog.Debugln("Send UE registration request")

	// receive nas authentication request
	nasAuthenticationRequestRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasAuthenticationRequestRaw)
	if err != nil {
		return fmt.Errorf("error read nas authentication request: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Authentication Request from RAN", n)

	nasPdu, err := nasDecode(u, nasAuthenticationRequestRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas authentication request: %+v", err)
	}
	authenticationRequest, ok := nasPdu.(*message.AuthReq)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected authenticatoin request", nasPdu)
	}
	u.NasLog.Tracef("NAS authentication request: %+v", authenticationRequest)
	u.NasLog.Debugln("Receive NAS Authentication Request from RAN")

	// calculate for RES* and send nas authentication response
	rand, autn := authenticationRequest.AuthParamRAND5GAuthChlg.Rand, authenticationRequest.AuthParamAUTN5GAuthChlg.Autn

	mcc := u.mcc
	if len(mcc) == 2 {
		mcc = "0" + mcc
	}
	mnc := u.mnc
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	snName := fmt.Sprintf("5G:mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)

	kAmf, kenc, kint, resStar, newSqn, err := deriveResStarAndSetKey(fmt.Sprintf("supi-%s", u.supi), u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg, u.authenticationSubscription.sequenceNumber, u.authenticationSubscription.authenticationManagementField, u.authenticationSubscription.encPermanentKey, u.authenticationSubscription.encOpcKey, rand, autn, snName)
	if err != nil {
		return fmt.Errorf("error derive res star and set key: %+v", err)
	} else {
		u.kAmf = kAmf

		if kN3iwf, derr := deriveKN3IWFSN(u.kAmf, "imsi-"+u.supi, uint8(constant.PDU_SESSION_ID)); derr != nil {
			u.NasLog.Errorf("derive K_N3IWF_SN: %v", derr)
		} else {
			u.kN3iwf = kN3iwf
			StartSNKeyTrigger("imsi-"+u.supi, uint8(constant.PDU_SESSION_ID), func() []byte { return u.kN3iwf }, u.NasLog.Warnf)
			u.NasLog.Infof("K_N3IWF_SN (UE-derived) SUPI=imsi-%s PDU=%d key=%x", u.supi, constant.PDU_SESSION_ID, kN3iwf)
		}
		copy(u.secCtx.KnasEnc[:], kenc[16:32])
		copy(u.secCtx.KnasInt[:], kint[16:32])
		u.authenticationSubscription.sequenceNumber = newSqn

		u.NasLog.Tracef("RES*: %+v", resStar)
		u.NasLog.Tracef("kAMF: %+v", kAmf)
		u.NasLog.Tracef("kNAS_ENC: %+v", kenc)
		u.NasLog.Tracef("kNAS_INT: %+v", kint)
		u.NasLog.Tracef("New SQN: %s", newSqn)
	}

	authenticationResponse, err := getAuthenticationResponse(resStar)
	if err != nil {
		return fmt.Errorf("error get authentication response: %+v", err)
	}
	u.NasLog.Tracef("Authentication response: %+v", authenticationResponse)

	n, err = u.ranControlPlaneConn.Write(authenticationResponse)
	if err != nil {
		return fmt.Errorf("error send authentication response: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of Authentication Response to RAN", n)
	u.NasLog.Debugln("Send Authentication Response to RAN")

	// receive nas security mode command message
	nasSecurityCommandRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasSecurityCommandRaw)
	if err != nil {
		return fmt.Errorf("error read nas security command: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Security Mode Command from RAN", n)

	nasPdu, err = nasDecode(u, nasSecurityCommandRaw[:n])
	if err != nil {
		return fmt.Errorf("error get nas pdu: %+v", err)
	}
	securityModeCommand, ok := nasPdu.(*message.SecModeCmd)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected security mode command", nasPdu)
	}
	u.NasLog.Tracef("NAS security mode command: %+v", securityModeCommand)
	u.NasLog.Debugln("Receive NAS Security Mode Command from RAN")

	u.secCtx.CipheringAlg = securityModeCommand.SelectedNASSecAlgos.CipheringAlgo
	u.secCtx.IntegrityAlg = securityModeCommand.SelectedNASSecAlgos.MsgIntAlgo

	kenc, kint, errAlg := deriveAlgorithmKey(u.kAmf, u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	if errAlg != nil {
		return fmt.Errorf("error deriving algorithm key: %v", errAlg)
	}
	copy(u.secCtx.KnasEnc[:], kenc[16:32])
	copy(u.secCtx.KnasInt[:], kint[16:32])

	// send nas security mode complete message
	registrationRequestWith5Gmm, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, u.get5GmmCapability(), nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request with 5GMM: %+v", err)
	}
	u.NasLog.Tracef("Registration request with 5GMM: %+v", registrationRequestWith5Gmm)

	nasSecurityModeCompleteMessage := getNasSecurityModeCompleteMessage(registrationRequestWith5Gmm)
	u.NasLog.Tracef("NAS security mode complete message: %+v", nasSecurityModeCompleteMessage)

	encodedNasSecurityModeCompleteMessage, err := nasEncode(nasSecurityModeCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx)
	if err != nil {
		return fmt.Errorf("error encode nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS security mode complete message: %+v", encodedNasSecurityModeCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasSecurityModeCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Security Mode Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Security Mode Complete Message to RAN")

	// receive nas registration accept
	nasRegistrationAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasRegistrationAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read nas registration accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Registration Accept from RAN", n)

	nasPdu, err = nasDecode(u, nasRegistrationAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas registration accept: %+v", err)
	}
	registrationAccept, ok := nasPdu.(*message.RegAccept)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected registration accept", nasPdu)
	}
	u.NasLog.Tracef("NAS registration accept: %+v", registrationAccept)
	u.NasLog.Debugln("Receive NAS Registration Accept from RAN")

	// send nas registration complete message to RAN
	nasRegistrationCompleteMessage := getNasRegistrationCompleteMessage()
	u.NasLog.Tracef("NAS registration complete message: %+v", nasRegistrationCompleteMessage)

	encodedNasRegistrationCompleteMessage, err := nasEncode(nasRegistrationCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS registration complete message: %+v", encodedNasRegistrationCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasRegistrationCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Registration Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Registration Complete Message to RAN")

	// receive nas configuration update command
	nasConfigurationUpdateCommandRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasConfigurationUpdateCommandRaw)
	if err != nil {
		return fmt.Errorf("error read nas configuration update command: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Configuration Update Command from RAN", n)

	nasPdu, err = nasDecode(u, nasConfigurationUpdateCommandRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas configuration update command: %+v", err)
	}
	configurationUpdateCommand, ok := nasPdu.(*message.CfgUpdateCmd)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected configuration update command", nasPdu)
	}
	u.NasLog.Tracef("NAS configuration update command: %+v", configurationUpdateCommand)
	u.NasLog.Debugln("Receive NAS Configuration Update Command from RAN")

	u.RanLog.Infoln("UE Registration finished")
	return nil
}

func (u *Ue) processPduSessionEstablishment() error {
	u.PduLog.Infoln("Processing PDU session establishment")

	// send pdu session establishment request
	pduSessionEstablishmentRequest, err := getPduSessionEstablishmentRequest(constant.PDU_SESSION_ID)
	if err != nil {
		return fmt.Errorf("error get pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("PDU session establishment request: %+v", pduSessionEstablishmentRequest)

	ulNasTransportPduSessionEstablishmentRequest := getUlNasTransportMessage(pduSessionEstablishmentRequest, constant.PDU_SESSION_ID, ie.ReqType_InitialReq, u.pduSession.dnn, u.pduSession.sNssai)
	u.NasLog.Tracef("UL NAS transport pdu session establishment request: %+v", ulNasTransportPduSessionEstablishmentRequest)

	encodedUlNasTransportPduSessionEstablishmentRequest, err := nasEncode(ulNasTransportPduSessionEstablishmentRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UL NAS transport pdu session establishment request: %+v", encodedUlNasTransportPduSessionEstablishmentRequest)

	n, err := u.ranControlPlaneConn.Write(encodedUlNasTransportPduSessionEstablishmentRequest)
	if err != nil {
		return fmt.Errorf("error send ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UL NAS transport pdu session establishment request to RAN", n)
	u.NasLog.Debugln("Send UL NAS transport pdu session establishment request to RAN")

	// receive pdu session establishment accept
	nasPduSessionEstablishmentAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasPduSessionEstablishmentAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read nas pdu session establishment accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS PDU Session Establishment Accept from RAN", n)

	nasPdu, err := nasDecode(u, nasPduSessionEstablishmentAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas pdu session establishment accept: %+v", err)
	}
	dlNasTransport, ok := nasPdu.(*message.DLNASTransport)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected pdu session establishment accept", nasPdu)
	}
	u.NasLog.Tracef("NAS PDU Session Establishment Accept: %+v", dlNasTransport)
	u.NasLog.Debugln("Receive NAS PDU Session Establishment Accept from RAN")

	// store ue information
	if err := u.extractUeInformationFromNasPduSessionEstablishmentAccept(dlNasTransport); err != nil {
		return fmt.Errorf("error extract ue information from nas pdu session establishment accept: %+v", err)
	}

	u.PduLog.Infof("UE %s PDU session establishment complete", u.supi)
	return nil
}

func (u *Ue) processUeDeregistration() error {
	u.RanLog.Infoln("Processing UE deregistration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	// send ue deregistration request
	deregistrationRequest := getUeDeRegistrationRequest(ie.AccessType_3gpp, 0x00, ie.NASKeyNA, mobileIdentity5GS)
	u.NasLog.Tracef("Get UE deregistration request: %+v", deregistrationRequest)

	encodedDeregistrationRequest, err := nasEncode(deregistrationRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UE deregistration request: %+v", encodedDeregistrationRequest)

	n, err := u.ranControlPlaneConn.Write(encodedDeregistrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE deregistration request to RAN", n)
	u.NasLog.Debugln("Send UE deregistration request to RAN")

	// receive ue deregistration accept
	ueDeRegistrationAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(ueDeRegistrationAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read ue deregistration accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of UE deregistration accept from RAN", n)

	nasPdu, err := nasDecode(u, ueDeRegistrationAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode ue deregistration accept: %+v", err)
	}
	ueDeRegistrationAccept, ok := nasPdu.(*message.DeregAcceptUEOrig)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected pdu session establishment accept", nasPdu)
	}
	u.NasLog.Tracef("NAS UE deregistration accept: %+v", ueDeRegistrationAccept)
	u.NasLog.Debugln("Receive NAS UE deregistration accept from RAN")

	u.RanLog.Infoln("UE deregistration complete")
	return nil
}

func (u *Ue) extractUeInformationFromNasPduSessionEstablishmentAccept(dlNasTransport *message.DLNASTransport) error {
	gsmMessage, err := getNasPduFromNasPduSessionEstablishmentAccept(dlNasTransport)
	if err != nil {
		return fmt.Errorf("error get nas pdu from nas pdu session establishment accept: %+v", err)
	}
	u.NasLog.Tracef("NAS message: %+v", gsmMessage)

	switch pduSessionEstablishmentAccept := gsmMessage.(type) {
	case *message.PDUSessEstAccept:
		if pduSessionEstablishmentAccept.PDUAddr != nil {
			pduAddress := pduSessionEstablishmentAccept.PDUAddr.IPv4
			u.pduSessionEstablishmentAccept.ueIp = fmt.Sprintf("%d.%d.%d.%d", pduAddress[0], pduAddress[1], pduAddress[2], pduAddress[3])
		}
		u.PduLog.Infof("PDU session UE IP: %s", u.pduSessionEstablishmentAccept.ueIp)

		if pduSessionEstablishmentAccept.AuthoQosRules != nil {
			qosRuleBytes, err := pduSessionEstablishmentAccept.AuthoQosRules.MarshalBinary()
			if err != nil {
				return fmt.Errorf("error marshal authorized qos rules: %+v", err)
			}
			u.pduSessionEstablishmentAccept.qosRule = qosRuleBytes
		}
		u.nrdc.specifiedFlow = append(u.nrdc.specifiedFlow, util.GetQosRule(u.pduSessionEstablishmentAccept.qosRule, u.UeLogger)...)
		u.PduLog.Infof("PDU session QoS rule: %+v", u.nrdc.specifiedFlow)

		if pduSessionEstablishmentAccept.DNN != nil {
			u.pduSessionEstablishmentAccept.dnn = pduSessionEstablishmentAccept.DNN.Value
		}
		u.PduLog.Infof("PDU session DNN: %s", u.pduSessionEstablishmentAccept.dnn)

		if pduSessionEstablishmentAccept.SNSSAI != nil {
			u.pduSessionEstablishmentAccept.sst = pduSessionEstablishmentAccept.SNSSAI.SST
			if sd, err := hex.DecodeString(pduSessionEstablishmentAccept.SNSSAI.SD); err == nil {
				copy(u.pduSessionEstablishmentAccept.sd[:], sd)
			}
		}
		u.PduLog.Infof("PDU session SNSSAI, sst: %d, sd: %s", u.pduSessionEstablishmentAccept.sst, fmt.Sprintf("%x%x%x", u.pduSessionEstablishmentAccept.sd[0], u.pduSessionEstablishmentAccept.sd[1], u.pduSessionEstablishmentAccept.sd[2]))
	case *message.PDUSessRelCmd:
		return fmt.Errorf("not implemented: PDUSessionReleaseCommand")
	case *message.PDUSessEstRej:
		return fmt.Errorf("not implemented: PDUSessionEstablishmentReject")
	default:
		return fmt.Errorf("not implemented: %T", gsmMessage)
	}

	return nil
}

func (u *Ue) waitForRanMessage(ctx context.Context, wg *sync.WaitGroup) {
	u.RanLog.Infoln("Waiting for RAN message")
	wg.Add(1)

	buffer := make([]byte, 1024)
	for {
		if err := u.ranControlPlaneConn.SetReadDeadline(time.Now().Add(1 * time.Second)); err != nil {
			u.RanLog.Errorf("Error set read deadline: %+v", err)
			goto STOP_WAITING
		}
		select {
		case <-ctx.Done():
			if err := u.ranControlPlaneConn.SetReadDeadline(time.Time{}); err != nil {
				u.RanLog.Errorf("Error set read deadline: %+v", err)
			}
			goto STOP_WAITING
		default:
			conn := u.ranControlPlaneConn
			n, err := conn.Read(buffer)
			if err != nil {
				if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
					if conn != u.ranControlPlaneConn {
						// handover re-anchored the control plane; keep
						// serving the new connection
						continue
					}
					goto STOP_WAITING
				}
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue
				}
				u.RanLog.Warnf("Error read from ran control plane: %+v", err)
			}

			msg := string(buffer[:n])
			switch {
			case msg == constant.UE_TUNNEL_UPDATE:
				go u.updateDataPlane()
			case strings.HasPrefix(msg, constant.UE_TUNNEL_UPDATE+" "):
				payload := strings.TrimSpace(msg[len(constant.UE_TUNNEL_UPDATE):])
				go u.updateDataPlaneTo([]byte(payload))
			case strings.HasPrefix(msg, constant.UE_COND_RECONFIG):
				u.handleCondReconfig([]byte(strings.TrimSpace(msg[len(constant.UE_COND_RECONFIG):])))
			case strings.HasPrefix(msg, constant.UE_HANDOVER_COMMAND):
				payload := strings.TrimSpace(msg[len(constant.UE_HANDOVER_COMMAND):])
				go u.performHandover([]byte(payload))
			case strings.HasPrefix(msg, constant.UE_SECONDARY_RELEASE):
				go u.releaseSecondary()
			case strings.HasPrefix(msg, constant.UE_SECONDARY_DRAIN):
				go u.drainSecondary("release-secondary")
			case strings.HasPrefix(msg, constant.UE_SECONDARY_CLOSED):
				go u.closeSecondaryAfterGrace()
			case strings.HasPrefix(msg, constant.UE_SECONDARY_RESTORE):
				go u.restoreSecondary()
			case strings.HasPrefix(msg, constant.UE_SWAP_COMPLETE):
				// The verdict may share a read with following bytes (e.g. a
				// DL NAS PDU); match it by prefix.
				keep := strings.HasPrefix(msg, constant.UE_SWAP_COMPLETE+constant.UE_SWAP_KEEP_SUFFIX)
				go u.finishSwapToN3iwf(true, keep, "swap complete")
			case strings.HasPrefix(msg, constant.UE_SWAP_FAILED):
				go u.finishSwapToN3iwf(false, false, "swap failed")
			default:
				u.RanLog.Warnf("Received unknown message from RAN: %+v", buffer[:n])
			}
		}
	}
STOP_WAITING:
	u.RanLog.Infoln("Stop waiting for RAN message")
	wg.Done()
}

func (u *Ue) setupTunnelDevice() error {
	u.TunLog.Infoln("Setting up UE tunnel device")

	if u.ignoreSetupTunnel {
		u.TunLog.Warnln("Ignore tunnel device, skip setup")
		return nil
	}

	waterInterface, err := bringUpUeTunnelDevice(u.ueTunnelDeviceName, u.ueIp)
	if err != nil {
		return fmt.Errorf("error bring up ue tunnel device: %+v", err)
	}
	u.TunLog.Debugln("Bring up ue tunnel device success")

	u.ueTunnelDevice = waterInterface

	// go routine for read data from TUN
	u.readFromTun = make(chan []byte)
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, err := u.ueTunnelDevice.Read(buffer)
			if err != nil {
				u.TunLog.Errorf("Error read from ue tunnel device: %+v", err)
				return
			}
			version := buffer[0] >> 4
			if version == 6 {
				continue
			}

			tmp := make([]byte, n)
			copy(tmp, buffer[:n])
			u.readFromTun <- tmp
		}
	}()
	u.TunLog.Debugln("Read from TUN started")

	// go routing for read data from RAN
	u.readFromRan = make(chan []byte, 2)
	// Reads the connection it was started for: a role swap may clear or
	// replace u.ranDataPlaneConn while it is open.
	go u.readDataPlane(u.ranDataPlaneConn, closedGate)
	u.TunLog.Debugln("Read from RAN started")

	if u.isNrdcEnabled() {
		go func() {
			buffer := make([]byte, 4096)
			for {
				n, err := u.dcRanDataPlaneConn.Read(buffer)
				if err != nil {
					if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
						u.TunLog.Debugln("DC RAN data plane connection closed")
						return
					}
					u.RanLog.Errorf("Error read from dc ran data plane: %+v", err)
				}

				tmp := make([]byte, n)
				copy(tmp, buffer[:n])
				if u.dpEndMarker(u.dcRanDataPlaneConn, tmp) {
					continue
				}
				u.readFromRan <- tmp
			}
		}()
		u.TunLog.Debugln("Read from DC RAN data plane started")
	}

	u.TunLog.Infof("UE tunnel device setup as %s", u.ueTunnelDeviceName)
	return nil
}

func (u *Ue) cleanUpTunnelDevice() error {
	u.TunLog.Infoln("Cleaning up UE tunnel device")

	if u.ignoreSetupTunnel {
		u.TunLog.Warnln("Ignore tunnel device, skip cleanup")
		return nil
	}

	close(u.readFromTun)
	close(u.readFromRan)

	if err := bringDownUeTunnelDevice(u.ueTunnelDeviceName); err != nil {
		return fmt.Errorf("error bring down ue tunnel device: %+v", err)
	}
	u.TunLog.Debugln("Bring down ue tunnel device success")

	u.TunLog.Infoln("UE tunnel device cleaned up")
	return nil
}

func (u *Ue) handleDataPlane(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(1)

	// forward data from TUN to RAN and RAN to TUN
	for {
		select {
		case <-ctx.Done():
			goto HANDLE_DATA_PLANE_FINISH
		case buffer := <-u.readFromTun:
			if !u.isNrdcEnabled() {
				if u.isHandoverInProgress() {
					continue // master bearer interrupted; drop, keep the writer alive
				}
				conn := u.ranDataPlaneConn
				if conn == nil {
					continue // N3IWF master: the MN leg is the IPsec tunnel, not ueTun0
				}
				n, err := conn.Write(buffer)
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						if conn != u.ranDataPlaneConn {
							continue // handover swapped the data plane
						}
						goto HANDLE_DATA_PLANE_FINISH
					}
					u.RanLog.Warnf("Error sent to ran data plane: %+v", err)
				}
				u.RanLog.Tracef("Sent %d bytes of data to RAN: %+v", n, buffer[:n])
			} else {
				if util.IsIpInSpecifiedFlow(buffer, u.nrdc.specifiedFlow) {
					conn := u.dcRanDataPlaneConn
					n, err := conn.Write(buffer)
					if err != nil {
						if errors.Is(err, net.ErrClosed) {
							if conn != u.dcRanDataPlaneConn {
								continue
							}
							goto HANDLE_DATA_PLANE_FINISH
						}
						u.RanLog.Warnf("Error sent to dc ran data plane: %+v", err)
					}
					u.RanLog.Tracef("Sent %d bytes of data to DC RAN: %+v", n, buffer[:n])
				} else {
					if u.isHandoverInProgress() {
						continue // master bearer interrupted; drop, keep the writer alive
					}
					conn := u.ranDataPlaneConn
					if conn == nil {
						continue // N3IWF master: no gNB data plane
					}
					n, err := conn.Write(buffer)
					if err != nil {
						if errors.Is(err, net.ErrClosed) {
							if conn != u.ranDataPlaneConn {
								continue
							}
							goto HANDLE_DATA_PLANE_FINISH
						}
						u.RanLog.Warnf("Error sent to ran data plane: %+v", err)
					}
					u.RanLog.Tracef("Sent %d bytes of data to RAN: %+v", n, buffer[:n])
				}
			}
		case buffer := <-u.readFromRan:
			n, err := u.ueTunnelDevice.Write(buffer)
			if err != nil {
				u.TunLog.Warnf("Error write to ue tunnel device: %+v", err)
			}
			u.TunLog.Tracef("Wrote %d bytes of data to TUN: %+v", n, buffer[:n])
		}
	}

HANDLE_DATA_PLANE_FINISH:
	wg.Done()
}

func (u *Ue) updateDataPlane() {
	u.TunLog.Infoln("Updating data plane")

	u.rwLock.Lock()
	defer u.rwLock.Unlock()

	if !u.nrdc.enable {
		conn, err := util.UdpDialWithOptionalLocalAddress(u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port, u.nrdc.dcLocalDataPlaneIp)
		if err != nil {
			u.TunLog.Errorf("Error connect to dc ran data plane: %+v", err)
			return
		}
		u.dcRanDataPlaneConn = conn

		_, err = u.dcRanDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi))
		if err != nil {
			u.TunLog.Errorf("Error send initial packet: %+v", err)
			return
		}
		u.RanLog.Debugln("Sent initial packet to DC RAN data plane UDP server")

		go func() {
			buffer := make([]byte, 4096)
			for {
				n, err := u.dcRanDataPlaneConn.Read(buffer)
				if err != nil {
					if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
						u.TunLog.Debugln("DC RAN data plane connection closed")
						return
					}
					u.RanLog.Errorf("Error read from dc ran data plane: %+v", err)
				}

				tmp := make([]byte, n)
				copy(tmp, buffer[:n])
				if u.dpEndMarker(u.dcRanDataPlaneConn, tmp) {
					continue
				}
				u.readFromRan <- tmp
			}
		}()
		u.TunLog.Debugln("Read from DC RAN data plane started")

		u.nrdc.enable = true
		u.TunLog.Infoln("Data plane is updated to NRDC mode")
	} else {
		if err := u.dcRanDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing DC RAN connection: %v", err)
		}

		u.nrdc.enable = false
		u.TunLog.Infoln("Data plane is updated to non-NRDC mode")
	}
}

// updateDataPlaneTo activates the dc leg toward a specified gNB data-plane
// endpoint (dynamic NR-DC addition to a non-configured partner). If a dc
// connection is already open it is replaced.
func (u *Ue) updateDataPlaneTo(payload []byte) {
	var target struct {
		DpIp   string `json:"dpIp"`
		DpPort int    `json:"dpPort"`
	}
	if err := json.Unmarshal(payload, &target); err != nil {
		u.TunLog.Errorf("Error unmarshal dc dial payload: %+v", err)
		return
	}
	u.TunLog.Infof("Updating data plane: dc leg to %s:%d", target.DpIp, target.DpPort)

	u.rwLock.Lock()
	defer u.rwLock.Unlock()

	if u.nrdc.enable && u.dcRanDataPlaneConn != nil {
		if err := u.dcRanDataPlaneConn.Close(); err != nil {
			u.UeLog.Warnf("Error closing previous DC RAN connection: %v", err)
		}
	}

	conn, err := util.UdpDialWithOptionalLocalAddress(target.DpIp, target.DpPort, u.nrdc.dcLocalDataPlaneIp)
	if err != nil {
		u.TunLog.Errorf("Error connect to dc ran data plane: %+v", err)
		u.nrdc.enable = false
		return
	}
	u.dcRanDataPlaneConn = conn

	if _, err = u.dcRanDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi)); err != nil {
		u.TunLog.Errorf("Error send initial packet: %+v", err)
		return
	}
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
					u.TunLog.Debugln("DC RAN data plane connection closed")
					return
				}
				u.RanLog.Errorf("Error read from dc ran data plane: %+v", err)
				return
			}
			tmp := make([]byte, n)
			copy(tmp, buffer[:n])
			if u.dpEndMarker(conn, tmp) {
				continue
			}
			u.readFromRan <- tmp
		}
	}()

	u.nrdc.enable = true
	u.TunLog.Infoln("Data plane is updated to NRDC mode (dynamic target)")
}

// performHandover re-anchors the UE to a new master gNB (MN->MN' flow).
// Order is make-before-break: dial the new data plane and announce the IMSI,
// dial the new control plane and attach (which triggers the target's
// PathSwitchRequest), swap the connections, then close the old ones.
func (u *Ue) setHandoverInProgress(v bool) {
	u.handoverMtx.Lock()
	u.handoverInProgress = v
	u.handoverMtx.Unlock()
}

func (u *Ue) isHandoverInProgress() bool {
	u.handoverMtx.Lock()
	defer u.handoverMtx.Unlock()
	return u.handoverInProgress
}

func (u *Ue) performHandover(payload []byte) {
	execStart := time.Now() // start of the execution: the emulated radio access counts from here
	var tAccess time.Time   // end of the emulated access (or of the fixed interruption)
	var target struct {
		CpIp           string `json:"cpIp"`
		CpPort         int    `json:"cpPort"`
		DpIp           string `json:"dpIp"`
		DpPort         int    `json:"dpPort"`
		N3iwf          bool   `json:"n3iwf"`
		KeepSecondary  bool   `json:"keepSecondary"`
		SnBridge       bool   `json:"snBridge"`
		DpEndMarker    bool   `json:"dpEndMarker"`
		DpEndAtCommand bool   `json:"dpEndAtCommand"`
		TransportHint  bool   `json:"transportHint"`
		InterruptMs    int    `json:"interruptMs"`
		// ReconfWithSync: emulated access to the target (radioaccess.go)
		ReconfWithSync *reconfWithSync `json:"reconfigurationWithSync"`
	}
	if err := json.Unmarshal(payload, &target); err != nil {
		u.RanLog.Errorf("Error unmarshal handover command: %+v", err)
		return
	}
	u.RanLog.Infof("Handover command: re-anchoring to CP %s:%d, DP %s:%d (N3IWF master: %v, keep secondary: %v)",
		target.CpIp, target.CpPort, target.DpIp, target.DpPort, target.N3iwf, target.KeepSecondary)
	if target.N3iwf {
		u.performSwapToN3iwf(target.CpIp, target.CpPort, target.KeepSecondary)
		return
	}
	// Transport hint (hohint.go): MN path to backup now unless the CHO notice
	// did it; back to available when the new master's DL is released, or at
	// once if the handover is abandoned.
	var hintGate chan struct{}
	var hintSwitch *hoSwitchWait
	if target.TransportHint {
		gen := u.commandTransportHint()
		defer func() {
			if hintGate == nil {
				u.endTransportHint(gen, "handover-aborted")
				return
			}
			go func(g chan struct{}, w *hoSwitchWait) {
				<-g
				why := "path-switched"
				if w != nil {
					select {
					case <-w.ch:
					case <-time.After(pathSwitchedTimeout):
						why = "path-switch-timeout"
					}
				}
				u.endTransportHint(gen, why)
			}(hintGate, hintSwitch)
		}()
	}

	// Plain Xn handover (break-before-make): mark handover BEFORE touching the
	// socket so the uplink writer drops master-bound packets instead of
	// writing to a closing socket (which would return ErrClosed and kill the
	// writer goroutine). Then detach the source data plane. Master-bound
	// uplink is dropped for the interruption - TCP retransmits afterward; the
	// writer never exits. DC-bound uplink is unaffected.
	handoverDoneBridge := false
	if target.SnBridge {
		// SN bridge (experiment): the MN DL already rides the SN leg; move the
		// MN uplink there too until the target is ready.
		u.RanLog.Infoln("Handover with SN bridge: MN uplink via the SN leg")
		u.runRoleHook("n3iwf")
		defer func() {
			if !handoverDoneBridge {
				u.runRoleHook("gnb")
			}
		}()
	}
	u.setHandoverInProgress(true)
	// Guarantee the flag is cleared on every exit path. On success it is
	// cleared explicitly at the swap (writer resumes on newDp); on any early
	// return this defer clears it so uplink is never left permanently dropped.
	handoverDone := false
	defer func() {
		if !handoverDone {
			u.setHandoverInProgress(false)
		}
	}()
	u.rwLock.Lock()
	oldDp := u.ranDataPlaneConn
	fromN3iwf := u.masterIsN3iwf
	u.rwLock.Unlock()
	// newDlGate: closed when the new data plane may deliver DL (make-before-
	// break: after the old one is drained; otherwise at once).
	newDlGate := make(chan struct{})
	if target.DpEndMarker && oldDp != nil && !fromN3iwf {
		u.drainOldDp(oldDp, newDlGate, target.DpEndAtCommand)
	} else {
		close(newDlGate)
		if oldDp != nil {
			if err := oldDp.Close(); err != nil {
				u.RanLog.Warnf("Error detaching old data plane: %+v", err)
			}
			u.RanLog.Infoln("Detached from source data plane (Xn handover, break-before-make)")
		}
	}

	if target.ReconfWithSync != nil {
		// Emulated Uu access to the target (SSB sync, PRACH, RAR, Msg3): no
		// link to the target until it completes; uplink stays dropped.
		u.emulateRadioAccess(*target.ReconfWithSync, execStart)
		tAccess = time.Now()
	} else if target.InterruptMs > 0 {
		// Emulated radio interruption (RACH to the target): no link to the
		// target yet; uplink stays dropped (handover in progress).
		u.RanLog.Infof("Emulated radio interruption: %d ms before attaching to the target", target.InterruptMs)
		time.Sleep(time.Duration(target.InterruptMs) * time.Millisecond)
	}

	if tAccess.IsZero() {
		tAccess = time.Now()
	}
	newDp, err := util.UdpDialWithOptionalLocalAddress(target.DpIp, target.DpPort, u.localDataPlaneIp)
	if err != nil {
		u.RanLog.Errorf("Error dial new ran data plane: %+v", err)
		return
	}
	if target.TransportHint {
		hintSwitch = &hoSwitchWait{conn: newDp, ch: make(chan struct{})}
		u.rwLock.Lock()
		u.hoSwitch = hintSwitch
		u.rwLock.Unlock()
	}
	go u.readDataPlane(newDp, newDlGate)

	newCp, err := util.TcpDialWithOptionalLocalAddress(target.CpIp, target.CpPort, "")
	if err != nil {
		u.RanLog.Errorf("Error dial new ran control plane: %+v", err)
		if closeErr := newDp.Close(); closeErr != nil {
			u.RanLog.Warnf("Error close new data plane: %+v", closeErr)
		}
		return
	}
	if _, err := newCp.Write([]byte(constant.UE_HANDOVER_ATTACH + " " + constant.UE_IMSI_PREFIX + u.supi)); err != nil {
		u.RanLog.Errorf("Error send handover attach: %+v", err)
		return
	}
	// Send the data-plane initial packet AFTER the attach line: the target
	// stores the IMSI maps synchronously when the attach lands, so the
	// initial packet wires on its first lookup instead of a retry cycle.
	if _, err := newDp.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi)); err != nil {
		u.RanLog.Errorf("Error send initial packet to new ran data plane: %+v", err)
		return
	}

	// Barrier: the target confirms its data-plane wiring is complete before
	// we abandon the old master. Until this arrives, uplink still flows
	// through the old connections, so nothing is lost while the target
	// finishes setup.
	if err := newCp.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		u.RanLog.Errorf("Error set read deadline on new control plane: %+v", err)
		return
	}
	readyBuffer := make([]byte, 64)
	n, err := newCp.Read(readyBuffer)
	if err != nil || string(readyBuffer[:n]) != constant.UE_HANDOVER_READY {
		u.RanLog.Errorf("Handover aborted: no ready confirmation from target (n=%d, err=%v)", n, err)
		if closeErr := newCp.Close(); closeErr != nil {
			u.RanLog.Warnf("Error close new control plane: %+v", closeErr)
		}
		if closeErr := newDp.Close(); closeErr != nil {
			u.RanLog.Warnf("Error close new data plane: %+v", closeErr)
		}
		return
	}
	if err := newCp.SetReadDeadline(time.Time{}); err != nil {
		u.RanLog.Warnf("Error clear read deadline: %+v", err)
	}
	tReady := time.Now()
	u.RanLog.Infoln("Target confirmed data plane ready; swapping connections")

	u.rwLock.Lock()
	oldCp := u.ranControlPlaneConn
	u.ranControlPlaneConn = newCp
	u.ranDataPlaneConn = newDp
	u.masterIsN3iwf = false
	u.rwLock.Unlock()
	if fromN3iwf || target.SnBridge {
		// Role swap back from the N3IWF, or end of the SN bridge: the MN leg
		// is ueTun0 again.
		u.runRoleHook("gnb")
		handoverDoneBridge = true
	}

	// New socket installed and target address wired (ready barrier passed):
	// resume uplink. The writer now sends through newDp.
	u.setHandoverInProgress(false)
	handoverDone = true
	hintGate = newDlGate

	// The old data plane is closed (break-before-make) or closes at its end
	// marker (drainOldDp); release the control plane.
	if err := oldCp.Close(); err != nil {
		u.RanLog.Warnf("Error close old control plane: %+v", err)
	}
	u.RanLog.Infoln("Handover re-anchor complete: control and data planes moved to new master")
	// Machine-readable timeline (unix ms) for the testbed analysis: command received, emulated access done,
	// target ready (attach + data-plane wiring confirmed), re-anchor complete.
	ms := func(t time.Time) float64 { return float64(t.UnixNano()) / 1e6 }
	u.RanLog.Infof("Handover timeline unix_ms: command %.3f access_done %.3f target_ready %.3f complete %.3f",
		ms(execStart), ms(tAccess), ms(tReady), ms(time.Now()))
}

func (u *Ue) GetRanDataPlaneConn() net.Conn {
	return u.ranDataPlaneConn
}

func (u *Ue) GetUeIp() string {
	return u.pduSessionEstablishmentAccept.ueIp
}

func (u *Ue) get5GmmCapability() *ie.Capability5GMM {
	return &ie.Capability5GMM{
		Length:   1,
		S1Mode:   true,
		HOAttach: true,
		LPP:      true,
	}
}

func (u *Ue) isNrdcEnabled() bool {
	u.rwLock.RLock()
	defer u.rwLock.RUnlock()

	return u.nrdc.enable
}

// runRoleHook runs $UE_ROLE_HOOK <gnb|n3iwf> (a testbed script) so that the
// UE's uplink policy routing follows the master leg: "gnb" = the MN traffic
// leaves through ueTun0, "n3iwf" = through the N3IWF tunnel. No-op if unset.
func (u *Ue) runRoleHook(master string) {
	hook := os.Getenv("UE_ROLE_HOOK")
	if hook == "" {
		return
	}
	start := time.Now()
	out, err := exec.Command(hook, master).CombinedOutput()
	if err != nil {
		u.UeLog.Errorf("Role hook %s %s failed: %v: %s", hook, master, err, strings.TrimSpace(string(out)))
		return
	}
	u.UeLog.Infof("Role hook %s %s done in %v: %s", hook, master, time.Since(start), strings.TrimSpace(string(out)))
}

// swapDpGrace is how long a released gNB leg's data plane keeps delivering
// DL after the uplink moved to the N3IWF (in-flight packets of that leg, and
// for "secondary release" the DC release that follows the notice).
// UE_SWAP_DP_GRACE_MS overrides the default 1000 ms.
func swapDpGrace() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("UE_SWAP_DP_GRACE_MS")); err == nil && v >= 0 {
		return time.Duration(v) * time.Millisecond
	}
	return time.Second
}

type pendingN3iwfSwap struct {
	// dpEnded: the old gNB's data-plane end marker arrived before the verdict
	// (the N3IWF releases the old gNB right after the path switch).
	dpEnded             atomic.Bool
	oldCp, oldDp, relay net.Conn
	keepSecondary       bool
	start               time.Time
	timer               *time.Timer
}

// performSwapToN3iwf moves the UE's N1 to the N3IWF (MN role swap), in two
// phases. The N3IWF user-plane leg already exists (n3iwue's IPsec + GRE), so
// only the control plane moves:
//  1. dial the relay through the signalling SA, attach, wait for "handover
//     ready", and read N1 from the relay from now on. The old master's CP/DP
//     stay open and the uplink keeps using the old master meanwhile (its UL
//     TEID stays valid at the UPF throughout the path switch and release).
//  2. on "swap complete" (path switched, old master released or kept) move
//     the uplink to the N3IWF leg (or keep the old master as the secondary);
//     on "swap failed" or a 15 s timeout revert the N1 to the old master.
func (u *Ue) performSwapToN3iwf(cpIp string, cpPort int, keepSecondary bool) {
	start := time.Now()
	newCp, err := util.TcpDialWithOptionalLocalAddress(cpIp, cpPort, "")
	if err != nil {
		u.RanLog.Errorf("Swap to N3IWF aborted: dial N3IWF N1 relay %s:%d: %+v", cpIp, cpPort, err)
		return
	}
	if _, err := newCp.Write([]byte(constant.UE_HANDOVER_ATTACH + " " + constant.UE_IMSI_PREFIX + u.supi)); err != nil {
		u.RanLog.Errorf("Swap to N3IWF aborted: send attach: %+v", err)
		_ = newCp.Close()
		return
	}
	if err := newCp.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = newCp.Close()
		return
	}
	ready := make([]byte, 64)
	n, err := newCp.Read(ready)
	if err != nil || string(ready[:n]) != constant.UE_HANDOVER_READY {
		u.RanLog.Errorf("Swap to N3IWF aborted: no ready confirmation (n=%d, err=%v)", n, err)
		_ = newCp.Close()
		return
	}
	_ = newCp.SetReadDeadline(time.Time{})

	u.rwLock.Lock()
	p := &pendingN3iwfSwap{oldCp: u.ranControlPlaneConn, oldDp: u.ranDataPlaneConn, relay: newCp,
		keepSecondary: keepSecondary, start: start}
	// The N3IWF's worst case to a verdict is ~22 s (path switch 10 s, UL TEID
	// 2 s, two release attempts 5 s each); the timer only covers a lost N3IWF.
	p.timer = time.AfterFunc(30*time.Second, func() {
		u.finishSwapToN3iwf(false, false, "timeout waiting for the swap verdict")
	})
	u.swapPending = p
	u.ranControlPlaneConn = newCp // N1 reads now come from the relay (verdict, later commands)
	u.rwLock.Unlock()
	// Wake the N1 read loop, which may sit in a read on the old master (1 s
	// deadline), so that it serves the relay (and the verdict) right away.
	if p.oldCp != nil {
		_ = p.oldCp.SetReadDeadline(time.Now())
	}
	u.RanLog.Infof("Swap to N3IWF: N1 relay %s:%d attached in %v; old master kept until the verdict",
		cpIp, cpPort, time.Since(start))
}

// finishSwapToN3iwf applies the N3IWF's verdict on a pending swap.
func (u *Ue) finishSwapToN3iwf(ok, keepOverride bool, why string) {
	u.rwLock.Lock()
	p := u.swapPending
	u.swapPending = nil
	if p == nil {
		u.rwLock.Unlock()
		if ok {
			u.RanLog.Warnf("Swap to N3IWF: %s without a pending swap", why)
		}
		return
	}
	p.timer.Stop()
	if !ok {
		u.earlyDpEnd, u.earlyDpEndConn = time.Time{}, nil
		u.ranControlPlaneConn = p.oldCp
		u.rwLock.Unlock()
		_ = p.relay.Close()
		u.RanLog.Errorf("Swap to N3IWF reverted (%s): N1 back on the old master", why)
		return
	}
	u.masterIsN3iwf = true
	if keepOverride && !p.keepSecondary {
		u.RanLog.Warnln("Swap to N3IWF: the old master could not be released at the core; keeping it as the secondary")
		p.keepSecondary = true
	}
	if p.keepSecondary {
		u.secondaryCp, u.secondaryDp = p.oldCp, p.oldDp // ranDataPlaneConn stays the gNB leg
	} else {
		// v2: the old gNB drains as the secondary until its end marker; set
		// under the same lock that clears swapPending so an end marker is
		// never missed in between.
		u.secondaryCp, u.secondaryDp = p.oldCp, p.oldDp
		u.ranDataPlaneConn = nil
		if u.earlyDpEndConn != nil && u.earlyDpEndConn == p.oldDp && time.Since(u.earlyDpEnd) < 2*time.Second {
			p.dpEnded.Store(true)
		}
	}
	u.earlyDpEnd, u.earlyDpEndConn = time.Time{}, nil
	u.rwLock.Unlock()

	if p.keepSecondary {
		u.RanLog.Infof("Swap to N3IWF complete in %v: the N3IWF is the master, the old gNB stays the secondary",
			time.Since(p.start))
		return
	}
	u.runRoleHook("n3iwf")
	// v2: the old gNB is released at the core with an End Marker; it sends
	// its data-plane end marker after the last DL packet (secondary set above).
	u.drainSecondary("swap to N3IWF")
	if p.dpEnded.Load() {
		u.closeSecondary()
		u.RanLog.Infoln("Secondary released at its end marker (received before the verdict): the N3IWF is the only leg")
	}
	u.RanLog.Infof("Swap to N3IWF complete in %v: the N3IWF is the master, the old gNB is being released "+
		"(draining until its end marker)", time.Since(p.start))
}

// closeSecondary closes a retained gNB secondary's connections.
func (u *Ue) closeSecondary() {
	u.rwLock.Lock()
	cp, dp := u.secondaryCp, u.secondaryDp
	u.secondaryCp, u.secondaryDp = nil, nil
	u.secondaryDrainStart = time.Time{}
	if dp != nil && u.ranDataPlaneConn == dp {
		u.ranDataPlaneConn = nil
	}
	u.rwLock.Unlock()
	if cp != nil {
		_ = cp.Close()
	}
	if dp != nil {
		_ = dp.Close()
	}
}

// releaseSecondary handles "secondary release" from the N3IWF master: move
// the uplink to the N3IWF leg and confirm with "secondary moved". The gNB
// connections stay open (DL may still arrive on them) until the N3IWF reports
// "secondary closed" (released at the core) or "secondary restore" (release
// failed: the uplink moves back, the gNB stays the secondary).
func (u *Ue) releaseSecondary() {
	u.rwLock.RLock()
	has := u.secondaryCp != nil || u.secondaryDp != nil
	cp := u.ranControlPlaneConn
	u.rwLock.RUnlock()
	if !has {
		u.RanLog.Warnln("Secondary release without a retained secondary")
		return
	}
	u.runRoleHook("n3iwf")
	if _, err := cp.Write([]byte(constant.UE_SECONDARY_MOVED)); err != nil {
		u.RanLog.Errorf("Secondary release: confirm to the N3IWF: %v", err)
	}
	u.RanLog.Infoln("Secondary release: uplink moved to the N3IWF leg; waiting for the core release")
}

// dpEndMarker consumes the gNB's in-band data-plane end marker: the released
// gNB secondary delivered its last DL packet. Close it now.
func (u *Ue) dpEndMarker(conn net.Conn, pkt []byte) bool {
	if len(pkt) != len(constant.UE_DATA_PLANE_END_MARKER) || string(pkt) != constant.UE_DATA_PLANE_END_MARKER {
		return false
	}
	// All bookkeeping under the write lock: finishSwapToN3iwf publishes the
	// secondary and clears swapPending under the same lock, so a marker is
	// either recorded on the pending swap or finds the secondary.
	u.rwLock.Lock()
	switch {
	case conn != nil && (conn == u.secondaryDp || conn == u.secondaryCp):
		since := u.secondaryDrainStart
		u.rwLock.Unlock()
		go func() {
			u.closeSecondary()
			if since.IsZero() {
				u.RanLog.Infoln("Secondary released at its end marker: the N3IWF is the only leg")
			} else {
				u.RanLog.Infof("Secondary released at its end marker, %v after the drain started: the N3IWF is the only leg",
					time.Since(since))
			}
		}()
	case u.hoDrain != nil && conn != nil && conn == u.hoDrain.conn:
		d := u.hoDrain
		u.rwLock.Unlock()
		d.end()
	case u.swapPending != nil && conn != nil && conn == u.swapPending.oldDp:
		u.swapPending.dpEnded.Store(true)
		u.rwLock.Unlock()
		u.RanLog.Infoln("Data-plane end marker from the old master before the swap verdict: closing it at the verdict")
	default:
		// It can beat the UE's handling of the N3IWF's "handover ready"
		// (swapPending not yet published): remember which connection ended.
		u.earlyDpEnd, u.earlyDpEndConn = time.Now(), conn
		u.rwLock.Unlock()
		u.RanLog.Infoln("Data-plane end marker without a draining secondary: kept for a pending swap verdict")
	}
	return true
}

// drainSecondary keeps the gNB secondary's DL open until its end marker, with
// a fallback close.
func (u *Ue) drainSecondary(why string) {
	u.rwLock.Lock()
	cp, dp := u.secondaryCp, u.secondaryDp
	u.secondaryDrainStart = time.Now()
	if dp != nil && u.ranDataPlaneConn == dp {
		u.ranDataPlaneConn = nil // uplink is on the N3IWF leg now
	}
	u.rwLock.Unlock()
	if cp == nil && dp == nil {
		return
	}
	wait := secondaryDrainLimit()
	time.AfterFunc(wait, func() {
		u.rwLock.RLock()
		same := u.secondaryCp == cp && u.secondaryDp == dp && (cp != nil || dp != nil)
		u.rwLock.RUnlock()
		if same {
			u.closeSecondary()
			u.RanLog.Warnf("Secondary (%s): no end marker within %v, closed anyway", why, wait)
		}
	})
}

func secondaryDrainLimit() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("UE_SECONDARY_DRAIN_MS")); err == nil && v > 0 {
		return time.Duration(v) * time.Millisecond
	}
	return 3 * time.Second
}

func (u *Ue) closeSecondaryAfterGrace() {
	time.Sleep(swapDpGrace() / 2)
	u.closeSecondary()
	u.RanLog.Infoln("Secondary released: the N3IWF is the only leg")
}

func (u *Ue) restoreSecondary() {
	u.runRoleHook("gnb")
	u.RanLog.Warnln("Secondary release failed at the core: uplink back on the gNB secondary")
}
