package constant

import "net/http"

type UeType string

// for cmd
const (
	BASIC_UE_NUM            = 1
	BASIC_UE_MAX_CONCURRENT = 10
)

// for RAN
const (
	NGAP_PPID uint32 = 0x3c000000

	UE_TYPE_RAN UeType = "ran"
	UE_TYPE_XN  UeType = "xn"
)

// for UE
const (
	PDU_SESSION_ID = 4
)

// between RAN and UE
const (
	UE_DATA_PLANE_INITIAL_PACKET = "initial packet"
	UE_TUNNEL_UPDATE             = "tunnel update"
	UE_HANDOVER_COMMAND          = "handover command"
	UE_HANDOVER_ATTACH           = "handover attach"
	UE_HANDOVER_READY            = "handover ready"
	UE_COND_RECONFIG             = "conditional reconfiguration"  // gNB -> UE: CHO notice (RRCReconfiguration with conditionalReconfiguration), see gnb/hohint.go
	UE_SECONDARY_RELEASE         = "secondary release"            // N3IWF master -> UE: the retained gNB secondary is released
	UE_SWAP_COMPLETE             = "swap complete"                // N3IWF -> UE: role swap to the N3IWF committed at the core
	UE_SWAP_FAILED               = "swap failed"                  // N3IWF -> UE: role swap aborted, revert N1 to the old master
	UE_SWAP_KEEP_SUFFIX          = " keep"                        // "swap complete keep": committed, the old master stays the secondary
	UE_SECONDARY_MOVED           = "secondary moved"              // UE -> N3IWF: uplink moved off the gNB secondary
	UE_SECONDARY_CLOSED          = "secondary closed"             // N3IWF -> UE: gNB secondary released at the core, close it
	UE_SECONDARY_RESTORE         = "secondary restore"            // N3IWF -> UE: release failed, keep the gNB secondary
	UE_SECONDARY_DRAIN           = "secondary drain"              // N3IWF -> UE (v2): gNB secondary released at the core; close it on its data-plane end marker
	UE_DATA_PLANE_END_MARKER     = "free-ran-ue dp end-marker"    // gNB -> UE on the data plane: last DL packet of this leg was delivered
	UE_DATA_PLANE_PATH_SWITCHED  = "free-ran-ue dp path-switched" // target gNB -> UE on the data plane: PathSwitch acknowledged, the core sends DL here
	UE_IMSI_PREFIX               = "imsi-"
)

// for logger
const (
	CONFIG_TAG = "CONFIG"

	GNB_TAG = "GNB"

	RAN_TAG = "RAN"
	UE_TAG  = "UE"
	CSL_TAG = "CSL"

	SCTP_TAG = "SCTP"
	UDP_TAG  = "UDP"
	NGAP_TAG = "NGAP"
	NAS_TAG  = "NAS"
	PDU_TAG  = "PDU"
	GTP_TAG  = "GTP"
	TUN_TAG  = "TUN"

	XN_TAG = "XN"

	CONSOLE_TAG = "CONSOLE"
	LOGIN_TAG   = "LOGIN"
	LOGOUT_TAG  = "LOGOUT"
	AUTH_TAG    = "AUTH"

	API_TAG = "API"
)

// for gtp
const (
	IS_NEXT_EXTENSION_HEADER = 0x04
	IS_SEQUENCE_NUMBER       = 0x02
	IS_N_PDU_NUMBER          = 0x01

	NEXT_EXTENSION_HEADER_TYPE_NO_MORE_EXTENSION_HEADERS = 0x00

	NEXT_EXTENSION_HEADER_TYPE_PDU_SESSION_CONTAINER        = 0x85
	NEXT_EXTENSION_HEADER_TYPE_PDU_SESSION_CONTAINER_LENGTH = 2
)

// API_PREFIX defines API path prefixes for gin
type API_PREFIX string

// for gin
const (
	API_PREFIX_GNB     API_PREFIX = "/api/gnb"
	API_PREFIX_UE      API_PREFIX = "/api/ue"
	API_PREFIX_CONSOLE API_PREFIX = "/api/console"
)

// for gNB
const (
	API_GNB_INFO        = "/info"
	API_GNB_INFO_METHOD = http.MethodGet

	API_GNB_UE_NRDC        = "/ue/nrdc"
	API_GNB_UE_NRDC_METHOD = http.MethodPost

	API_GNB_UE_HANDOVER        = "/ue/handover"
	API_GNB_UE_HANDOVER_METHOD = http.MethodPost
)

// for console
const (
	APPLICATION_JSON = "application/json"

	API_REQUEST_GNB_INFO        = API_PREFIX_GNB + API_GNB_INFO
	API_REQUEST_GNB_INFO_METHOD = API_GNB_INFO_METHOD

	API_REQUEST_GNB_UE_NRDC        = API_PREFIX_GNB + API_GNB_UE_NRDC
	API_REQUEST_GNB_UE_NRDC_METHOD = API_GNB_UE_NRDC_METHOD

	API_REQUEST_GNB_UE_HANDOVER        = API_PREFIX_GNB + API_GNB_UE_HANDOVER
	API_REQUEST_GNB_UE_HANDOVER_METHOD = API_GNB_UE_HANDOVER_METHOD
)
