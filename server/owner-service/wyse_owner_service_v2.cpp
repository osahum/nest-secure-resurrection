#include <arpa/inet.h>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <sys/time.h>
#include <vector>

#include "ToolCommon.h"
#include "MockPairingServer.h"
#include "TestWeaveTunnelServer.h"
#include <InetLayer/InetInterface.h>
#include <Weave/Core/WeaveEncoding.h>
#include <Weave/Core/WeaveExchangeMgr.h>
#include <Weave/Core/WeaveKeyIds.h>
#include <Weave/Core/WeaveTLV.h>
#include <Weave/Profiles/WeaveProfiles.h>
#include <Weave/Profiles/common/CommonProfile.h>
#include <Weave/Profiles/security/WeaveApplicationKeys.h>
#include <Weave/Profiles/security/WeaveCASE.h>
#include <Weave/Profiles/security/WeavePasscodes.h>
#include <Weave/Profiles/security/WeaveSig.h>
#include <Weave/Profiles/service-directory/ServiceDirectory.h>
#include <Weave/Support/CodeUtils.h>
#include <Weave/Support/crypto/WeaveCrypto.h>

extern WeaveTunnelServer gTunServer;

using namespace nl::Inet;
using namespace nl::Weave;
using namespace nl::Weave::TLV;
using namespace nl::Weave::Encoding;
using namespace nl::Weave::Profiles;
using namespace nl::Weave::Profiles::Security;
using namespace nl::Weave::Profiles::Security::CASE;
using namespace nl::Weave::Profiles::ServiceDirectory;

namespace {

static constexpr uint64_t kDefaultGuardId = 0x18b4300000000001ULL;
static constexpr uint64_t kDirEndpointId = 0x18B4300200000001ULL;
static constexpr uint64_t kSwUpdateEndpointId = 0x18B4300200000002ULL;
static constexpr uint64_t kWdmEndpointId = 0x18B4300200000003ULL;
static constexpr uint64_t kLogUploadEndpointId = 0x18B4300200000004ULL;
static constexpr uint64_t kTimeEndpointId = 0x18B4300200000005ULL;
static constexpr uint64_t kPairingEndpointId = 0x18B4300200000010ULL;
static constexpr uint64_t kTunnelEndpointId = 0x18B4300200000011ULL;
static constexpr uint64_t kRouterEndpointId = 0x18B4300200000012ULL;
static constexpr uint64_t kFileDownloadEndpointId = 0x18B4300200000013ULL;
static constexpr uint64_t kBastionEndpointId = 0x18B4300200000014ULL;
static constexpr uint64_t kDevCaEndpointId = 0x18B4300200000016ULL;

static const uint64_t kGatewayCaseEndpoints[] = {
    kWdmEndpointId,
    kTimeEndpointId,
    kPairingEndpointId,
    kTunnelEndpointId,
    kRouterEndpointId,
};

static const uint64_t kGatewayEndpoints[] = {
    kLogUploadEndpointId,
    kSwUpdateEndpointId,
    kTimeEndpointId,
    kPairingEndpointId,
    kTunnelEndpointId,
    kRouterEndpointId,
    kFileDownloadEndpointId,
    kBastionEndpointId,
    kDevCaEndpointId,
    kWdmEndpointId,
};

struct EndpointCreds {
    std::vector<uint8_t> cert;
    std::vector<uint8_t> key;
};

struct ServiceConfigV2 {
    std::string role = "directory";
    std::string certDir = "/service/certs";
    std::string advertiseHost = "127.0.0.1";
    std::string gatewayHost;
    std::string pairingHost;
    uint16_t gatewayPort = 11098;
    uint16_t pairingPort = 11097;
    uint64_t allowedGuardId = kDefaultGuardId;
    std::set<uint64_t> allowedPeerIds;
    bool allowAnyGuard = false;
};

static ServiceConfigV2 gConfig;
static std::set<uint64_t> gDynamicDetectIds;

static bool IsAllowedDeviceNode(uint64_t nodeId)
{
    return gConfig.allowAnyGuard ||
           nodeId == gConfig.allowedGuardId ||
           gConfig.allowedPeerIds.count(nodeId) > 0 ||
           gDynamicDetectIds.count(nodeId) > 0;
}

static bool ReadBinaryFile(const std::string &path, std::vector<uint8_t> &out)
{
    FILE *f = fopen(path.c_str(), "rb");
    if (!f)
        return false;
    if (fseek(f, 0, SEEK_END) != 0)
    {
        fclose(f);
        return false;
    }
    long size = ftell(f);
    if (size <= 0 || size > 65535 || fseek(f, 0, SEEK_SET) != 0)
    {
        fclose(f);
        return false;
    }
    out.resize(static_cast<size_t>(size));
    size_t readBytes = fread(out.data(), 1, static_cast<size_t>(size), f);
    fclose(f);
    return readBytes == static_cast<size_t>(size);
}

class MultiEndpointCASEAuth : public WeaveCASEAuthDelegate
{
public:
    std::map<uint64_t, EndpointCreds> endpoints;

    bool LoadFromDir(const std::string &dir)
    {
        for (size_t i = 0; i < sizeof(kGatewayCaseEndpoints) / sizeof(kGatewayCaseEndpoints[0]); ++i)
        {
            uint64_t epId = kGatewayCaseEndpoints[i];
            char hexId[32];
            snprintf(hexId, sizeof(hexId), "%016" PRIx64, epId);
            std::string certPath = dir + "/" + hexId + ".weave";
            std::string keyPath = dir + "/" + hexId + ".key.weave";

            EndpointCreds creds;
            if (!ReadBinaryFile(certPath, creds.cert) || !ReadBinaryFile(keyPath, creds.key))
            {
                fprintf(stderr, "Missing endpoint credential files %s / %s\n", certPath.c_str(), keyPath.c_str());
                return false;
            }
            endpoints[epId] = creds;
            printf("Loaded CASE credential for endpoint 0x%016" PRIx64 " (cert=%zu key=%zu)\n",
                   epId, creds.cert.size(), creds.key.size());
        }
        fflush(stdout);
        return true;
    }

    std::vector<uint8_t> selfTestCaBuf;

    WEAVE_ERROR MaybeLoadSelfTestCA(WeaveCertificateSet &certSet)
    {
        const char *allowSelfTest = getenv("GUARD_ALLOW_SELF_TEST");
        const char *caFile = getenv("GUARD_SELF_TEST_CA_FILE");
        if (!allowSelfTest || strcmp(allowSelfTest, "1") != 0 || !caFile || !*caFile)
            return WEAVE_NO_ERROR;
        if (selfTestCaBuf.empty() && !ReadBinaryFile(caFile, selfTestCaBuf))
        {
            fprintf(stderr, "Failed to read GUARD_SELF_TEST_CA_FILE: %s\n", caFile);
            return WEAVE_ERROR_CERT_LOAD_FAIL;
        }
        WeaveCertificateData *cert = NULL;
        WEAVE_ERROR err = certSet.LoadCert(selfTestCaBuf.data(), static_cast<uint16_t>(selfTestCaBuf.size()), 0, cert);
        if (err == WEAVE_NO_ERROR && cert != NULL)
        {
            cert->CertFlags |= kCertFlag_IsTrusted;
        }
        return err;
    }

    const EndpointCreds *ResolveEndpoint(bool isInitiator, uint64_t &resolvedId) const
    {
        uint64_t targetId = FabricState.LocalNodeId;
        if (!isInitiator && ExchangeMgr.LastDispatchedDestNodeId != 0)
        {
            targetId = ExchangeMgr.LastDispatchedDestNodeId;
        }
        resolvedId = targetId;
        std::map<uint64_t, EndpointCreds>::const_iterator it = endpoints.find(targetId);
        if (it != endpoints.end())
        {
            return &it->second;
        }
        return NULL;
    }

#if WEAVE_CONFIG_LEGACY_CASE_AUTH_DELEGATE
    WEAVE_ERROR GetNodeCertInfo(bool isInitiator, uint8_t *buf, uint16_t bufSize, uint16_t &certInfoLen) __OVERRIDE
    {
        uint64_t resolvedId = 0;
        const EndpointCreds *creds = ResolveEndpoint(isInitiator, resolvedId);
        if (creds != NULL)
        {
            printf("CASE GetNodeCertInfo using endpoint 0x%016" PRIx64 "\n", resolvedId);
            fflush(stdout);
            return EncodeCASECertInfo(buf, bufSize, certInfoLen,
                                      creds->cert.data(), static_cast<uint16_t>(creds->cert.size()),
                                      NULL, 0);
        }
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).GetNodeCertInfo(isInitiator, buf, bufSize, certInfoLen);
    }

    WEAVE_ERROR GetNodePrivateKey(bool isInitiator, const uint8_t *&weavePrivKey, uint16_t &weavePrivKeyLen) __OVERRIDE
    {
        uint64_t resolvedId = 0;
        const EndpointCreds *creds = ResolveEndpoint(isInitiator, resolvedId);
        if (creds != NULL)
        {
            weavePrivKey = creds->key.data();
            weavePrivKeyLen = static_cast<uint16_t>(creds->key.size());
            return WEAVE_NO_ERROR;
        }
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).GetNodePrivateKey(isInitiator, weavePrivKey, weavePrivKeyLen);
    }

    WEAVE_ERROR ReleaseNodePrivateKey(const uint8_t *weavePrivKey) __OVERRIDE
    {
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR GetNodePayload(bool isInitiator, uint8_t *buf, uint16_t bufSize, uint16_t &payloadLen) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).GetNodePayload(isInitiator, buf, bufSize, payloadLen);
    }

    WEAVE_ERROR BeginCertValidation(bool isInitiator, WeaveCertificateSet &certSet, ValidationContext &validCtx) __OVERRIDE
    {
        WEAVE_ERROR err = static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).BeginCertValidation(isInitiator, certSet, validCtx);
        if (err == WEAVE_NO_ERROR)
        {
            err = MaybeLoadSelfTestCA(certSet);
        }
        return err;
    }

    WEAVE_ERROR HandleCertValidationResult(bool isInitiator, WEAVE_ERROR &validRes, WeaveCertificateData *peerCert,
                                           uint64_t peerNodeId, WeaveCertificateSet &certSet, ValidationContext &validCtx) __OVERRIDE
    {
        WEAVE_ERROR err = static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).HandleCertValidationResult(
            isInitiator, validRes, peerCert, peerNodeId, certSet, validCtx);
        printf("CASE peer validation node=0x%016" PRIx64 " res=%d (%s)\n",
               peerNodeId, validRes, nl::ErrorStr(validRes));
        fflush(stdout);
        return err;
    }

    WEAVE_ERROR EndCertValidation(WeaveCertificateSet &certSet, ValidationContext &validCtx) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).EndCertValidation(certSet, validCtx);
    }
#else
    WEAVE_ERROR EncodeNodeCertInfo(const BeginSessionContext &msgCtx, TLVWriter &writer) __OVERRIDE
    {
        uint64_t resolvedId = 0;
        const EndpointCreds *creds = ResolveEndpoint(msgCtx.IsInitiator(), resolvedId);
        if (creds != NULL)
        {
            printf("CASE EncodeNodeCertInfo using endpoint 0x%016" PRIx64 "\n", resolvedId);
            fflush(stdout);
            return EncodeCASECertInfo(writer, creds->cert.data(), static_cast<uint16_t>(creds->cert.size()), NULL, 0);
        }
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).EncodeNodeCertInfo(msgCtx, writer);
    }

    WEAVE_ERROR GenerateNodeSignature(const BeginSessionContext &msgCtx, const uint8_t *msgHash, uint8_t msgHashLen,
                                      TLVWriter &writer, uint64_t tag) __OVERRIDE
    {
        uint64_t resolvedId = 0;
        const EndpointCreds *creds = ResolveEndpoint(msgCtx.IsInitiator(), resolvedId);
        if (creds != NULL)
        {
            return GenerateAndEncodeWeaveECDSASignature(writer, tag, msgHash, msgHashLen,
                                                        creds->key.data(), static_cast<uint16_t>(creds->key.size()));
        }
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).GenerateNodeSignature(msgCtx, msgHash, msgHashLen, writer, tag);
    }

    WEAVE_ERROR EncodeNodePayload(const BeginSessionContext &msgCtx, uint8_t *payloadBuf, uint16_t payloadBufSize,
                                  uint16_t &payloadLen) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).EncodeNodePayload(msgCtx, payloadBuf, payloadBufSize, payloadLen);
    }

    WEAVE_ERROR BeginValidation(const BeginSessionContext &msgCtx, ValidationContext &validCtx,
                                WeaveCertificateSet &certSet) __OVERRIDE
    {
        WEAVE_ERROR err = static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).BeginValidation(msgCtx, validCtx, certSet);
        if (err == WEAVE_NO_ERROR)
        {
            err = MaybeLoadSelfTestCA(certSet);
        }
        return err;
    }

    WEAVE_ERROR HandleValidationResult(const BeginSessionContext &msgCtx, ValidationContext &validCtx,
                                       WeaveCertificateSet &certSet, WEAVE_ERROR &validRes) __OVERRIDE
    {
        WEAVE_ERROR err = static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).HandleValidationResult(
            msgCtx, validCtx, certSet, validRes);
        printf("CASE peer validation node=0x%016" PRIx64 " res=%d (%s)\n",
               msgCtx.PeerNodeId, validRes, nl::ErrorStr(validRes));
        fflush(stdout);
        return err;
    }

    void EndValidation(const BeginSessionContext &msgCtx, ValidationContext &validCtx,
                       WeaveCertificateSet &certSet) __OVERRIDE
    {
        static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).EndValidation(msgCtx, validCtx, certSet);
    }
#endif
};

static MultiEndpointCASEAuth gMultiCASEAuth;

static void WriteDirectoryEntry(uint8_t *&p, uint64_t endpointId, const std::string &host, uint16_t port)
{
    *p++ = static_cast<uint8_t>(kDirectoryEntryType_HostPortList | 1);
    LittleEndian::Write64(p, endpointId);
    if (port == 11095)
    {
        *p++ = static_cast<uint8_t>(kHostIdType_FullyQualified); // 0x00: fully qualified host, default port 11095
    }
    else
    {
        *p++ = kMask_PortIdPresent; // 0x08: fully qualified host, port present, no suffix
    }
    *p++ = static_cast<uint8_t>(host.size());
    memcpy(p, host.data(), host.size());
    p += host.size();
    if (port != 11095)
    {
        LittleEndian::Write16(p, port);
    }
}

static uint64_t NowEpochMsec()
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return static_cast<uint64_t>(tv.tv_sec) * 1000ULL + static_cast<uint64_t>(tv.tv_usec / 1000);
}

static void HandleDirectoryQuery(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *msgInfo,
                                 uint32_t profileId, uint8_t msgType, PacketBuffer *request)
{
    PacketBuffer::Free(request);

    if (profileId != kWeaveProfile_ServiceDirectory || msgType != kMsgType_ServiceEndpointQuery)
    {
        WeaveServerBase::SendStatusReport(ec, kWeaveProfile_Common, Common::kStatus_UnsupportedMessage, WEAVE_NO_ERROR);
        ec->Close();
        return;
    }

    if (!msgInfo || msgInfo->PeerAuthMode != kWeaveAuthMode_CASE_Device ||
        msgInfo->EncryptionType == kWeaveEncryptionType_None ||
        !IsAllowedDeviceNode(msgInfo->SourceNodeId) ||
        !IsAllowedDeviceNode(ec->PeerNodeId))
    {
        printf("Directory denied query from node=0x%016llx authMode=%u enc=%u\n",
               static_cast<unsigned long long>(msgInfo ? msgInfo->SourceNodeId : 0ULL),
               msgInfo ? static_cast<unsigned>(msgInfo->PeerAuthMode) : 0U,
               msgInfo ? static_cast<unsigned>(msgInfo->EncryptionType) : 0U);
        fflush(stdout);
        WeaveServerBase::SendStatusReport(ec, kWeaveProfile_Common, Common::kStatus_AccessDenied, WEAVE_NO_ERROR);
        ec->Close();
        return;
    }

    PacketBuffer *reply = PacketBuffer::New();
    if (!reply)
    {
        ec->Close();
        return;
    }

    uint8_t *start = reply->Start();
    uint8_t *p = start;

    const std::string &gwHost = gConfig.gatewayHost.empty() ? gConfig.advertiseHost : gConfig.gatewayHost;
    const std::string &pairHost = gConfig.pairingHost.empty() ? gConfig.advertiseHost : gConfig.pairingHost;

    // 5 entries + time fields present (0x40 | 5 = 0x45), no suffix table
    *p++ = static_cast<uint8_t>(kMask_TimeFieldsPresent | 5);
    WriteDirectoryEntry(p, kTunnelEndpointId, gwHost, gConfig.gatewayPort);
    WriteDirectoryEntry(p, kRouterEndpointId, gwHost, gConfig.gatewayPort);
    WriteDirectoryEntry(p, kPairingEndpointId, pairHost, gConfig.pairingPort);
    WriteDirectoryEntry(p, kWdmEndpointId, gwHost, gConfig.gatewayPort);
    WriteDirectoryEntry(p, kTimeEndpointId, gwHost, gConfig.gatewayPort);

    LittleEndian::Write64(p, NowEpochMsec());
    LittleEndian::Write32(p, 1U);

    reply->SetDataLength(static_cast<uint16_t>(p - start));
    WEAVE_ERROR err = ec->SendMessage(kWeaveProfile_ServiceDirectory, kMsgType_ServiceEndpointResponse, reply);
    printf("Owner directory authenticated node=0x%016" PRIx64 " response=%d entries=5 host=%s gw=%s:%u pair=%s:%u\n",
           msgInfo->SourceNodeId, err, gConfig.advertiseHost.c_str(),
           gwHost.c_str(), gConfig.gatewayPort, pairHost.c_str(), gConfig.pairingPort);
    fflush(stdout);
    ec->Close();
}

static void MaybeProbeSharedCaseWdm(const IPPacketInfo *pktInfo, const WeaveMessageInfo *msgInfo);

static void HandleDiagnosticProfile(ExchangeContext *ec, const IPPacketInfo *pktInfo, const WeaveMessageInfo *msgInfo,
                                    uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    uint16_t len = payload ? payload->DataLength() : 0;
    char hexBuf[2049];
    size_t hexPos = 0;
    if (payload && len > 0)
    {
        const uint8_t *data = payload->Start();
        uint16_t dumpLen = len > 1024 ? 1024 : len;
        static const char kHex[] = "0123456789abcdef";
        for (uint16_t i = 0; i < dumpLen; ++i)
        {
            hexBuf[hexPos++] = kHex[(data[i] >> 4) & 0x0f];
            hexBuf[hexPos++] = kHex[data[i] & 0x0f];
        }
    }
    hexBuf[hexPos] = '\0';
    PacketBuffer::Free(payload);
    printf("Gateway diagnostic profile=0x%08x msgType=0x%02x src=0x%016llx dst=0x%016llx"
           " auth=%u keyId=0x%04x enc=%u con=%u srcPort=%u dstPort=%u len=%u\n",
           profileId, msgType,
           static_cast<unsigned long long>(msgInfo ? msgInfo->SourceNodeId : 0ULL),
           static_cast<unsigned long long>(msgInfo ? msgInfo->DestNodeId : 0ULL),
           msgInfo ? static_cast<unsigned>(msgInfo->PeerAuthMode) : 0U,
           msgInfo ? static_cast<unsigned>(msgInfo->KeyId) : 0U,
           msgInfo ? static_cast<unsigned>(msgInfo->EncryptionType) : 0U,
           (ec && ec->Con != NULL) ? 1U : 0U,
           pktInfo ? static_cast<unsigned>(pktInfo->SrcPort) : 0U,
           pktInfo ? static_cast<unsigned>(pktInfo->DestPort) : 0U,
           len);
    if (hexPos > 0)
    {
        printf("Gateway diagnostic payload hex=%s\n", hexBuf);
    }
    fflush(stdout);
    uint64_t savedNodeId = FabricState.LocalNodeId;
    if (msgInfo && msgInfo->DestNodeId != 0ULL)
        FabricState.LocalNodeId = msgInfo->DestNodeId;
    WeaveServerBase::SendStatusReport(
        ec, kWeaveProfile_Common, Common::kStatus_UnsupportedMessage, WEAVE_NO_ERROR,
        ec->HasPeerRequestedAck() ? ExchangeContext::kSendFlag_RequestAck : 0);
    FabricState.LocalNodeId = savedNodeId;
    ec->Close();
    if (!ec || ec->Con == NULL)
    {
        MaybeProbeSharedCaseWdm(pktInfo, msgInfo);
    }
}

static std::string PayloadToHex(PacketBuffer *payload, size_t maxBytes = 0)
{
    uint16_t len = payload ? payload->DataLength() : 0;
    if (len == 0)
        return std::string();
    std::string hex;
    size_t dumpLen = (maxBytes > 0 && len > maxBytes) ? maxBytes : len;
    hex.reserve(dumpLen * 2);
    const uint8_t *data = payload->Start();
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < dumpLen; ++i)
    {
        hex.push_back(kHex[(data[i] >> 4) & 0x0f]);
        hex.push_back(kHex[data[i] & 0x0f]);
    }
    return hex;
}

static void LogHexBuffer(const char *prefix, PacketBuffer *payload, size_t maxBytes = 4096)
{
    std::string hex = PayloadToHex(payload, maxBytes);
    if (hex.empty())
        return;
    printf("%s%s\n", prefix, hex.c_str());
    fflush(stdout);
}

static std::string NowUtcIso8601()
{
    time_t now = time(NULL);
    struct tm tmUtc;
    gmtime_r(&now, &tmUtc);
    char buf[80];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
             tmUtc.tm_year + 1900, tmUtc.tm_mon + 1, tmUtc.tm_mday,
             tmUtc.tm_hour, tmUtc.tm_min, tmUtc.tm_sec);
    return std::string(buf);
}

struct WdmPacketRecord {
    uint64_t seq = 0;
    std::string tsUtc;
    std::string hex;
};

struct WdmLiveState {
    uint64_t nextSubId = 0x1001ULL;
    bool active = false;
    bool hasPeer = false;
    uint64_t guardNodeId = 0;
    uint64_t serviceEndpointId = kWdmEndpointId;
    uint64_t subscriptionId = 0;
    IPAddress guardAddr = IPAddress::Any;
    uint16_t guardPort = 0;
    InterfaceId guardIntf = INET_NULL_INTERFACEID;
    uint16_t keyId = 0;
    uint8_t encType = kWeaveEncryptionType_None;
    uint32_t timeoutSec = 120U;
    std::string subscribedAtUtc;
    std::string subscribeReqHex;
    std::string lastNotifyUtc;
    std::string lastKeepaliveUtc;
    uint64_t notifyCount = 0;
    uint64_t keepaliveCount = 0;
    bool counterSubConfirmed = false;
    uint64_t nextSeq = 1;
    std::vector<WdmPacketRecord> initialNotifys;
    std::map<std::string, WdmPacketRecord> latestTraitPackets;
    std::deque<WdmPacketRecord> recentDeltas;
    bool hasSettingsPush = false;
    std::string lastSettingsPushUtc;
    uint32_t lastSettingsAckProfile = 0;
    uint16_t lastSettingsAckCode = 0;
    uint64_t settingsDataVersion = 0;
    bool settingsPincodesConfigured = false;
    bool settingsConfigDone = false;
    std::string settingsTimezone;
};

static WdmLiveState gLiveState;

struct DetectWdmState {
    uint64_t nodeId = 0;
    uint64_t serviceEndpointId = kWdmEndpointId;
    uint64_t subscriptionId = 0;
    bool hasPeer = false;
    IPAddress peerAddr = IPAddress::Any;
    uint16_t peerPort = 0;
    InterfaceId peerIntf = INET_NULL_INTERFACEID;
    uint16_t keyId = 0;
    uint8_t encType = kWeaveEncryptionType_None;
    uint32_t timeoutSec = 120U;
    std::string subscribedAtUtc;
    std::string lastNotifyUtc;
    std::string lastKeepaliveUtc;
    std::string subscribeReqHex;
    uint64_t notifyCount = 0;
    uint64_t keepaliveCount = 0;
    bool counterSubConfirmed = false;
    uint64_t nextSeq = 1;
    std::vector<WdmPacketRecord> initialNotifys;
    std::map<std::string, WdmPacketRecord> latestTraitPackets;
    std::deque<WdmPacketRecord> recentDeltas;
    uint32_t lastSettingsAckProfile = 0;
    uint16_t lastSettingsAckCode = 0;
    bool pendingSettingsPush = false;
};

static std::map<uint64_t, DetectWdmState> gDetects;

struct DetectSettingsEntry {
    uint64_t nodeId = 0ULL;
    uint32_t majorFixtureType = 1U;
    uint32_t minorFixtureType = 2U;
    int32_t whereAnnotationId = 0;
    std::string whereLabel = "Entryway";
    std::string fixtureLabel = "Front Door";
    bool quietOpenEnabled = true;
    uint32_t pathlightBrightness = 2U;
    uint32_t chimeSound = 1U;
    bool motionEnabled = true;
    bool homeEnabled = true;
    bool awayEnabled = true;
};

struct GuardUserEntry {
    uint16_t dictKey = 1U;
    uint64_t userId = 0x18b4300000000001ULL;
    std::string pin;
    bool enabled = true;
};

struct NfcTokenEntry {
    uint16_t dictKey = 1U;
    uint64_t tokenId = 0ULL;
    uint64_t userId = 0x18b4300000000001ULL;
    std::vector<uint8_t> publicKey;
    bool enabled = true;
};

struct GuardSettingsConfig {
    bool valid = false;
    std::vector<NfcTokenEntry> nfcTokens;
    std::string pin;
    uint64_t userId = 0x18b4300000000001ULL;
    std::vector<GuardUserEntry> users;
    std::vector<DetectSettingsEntry> detects;
    std::string timezoneName = "UTC";
    int32_t utcOffsetMinutes = 0;
    uint32_t exitAllowanceSec = 60U;
    uint32_t prealarmAwaySec = 30U;
    uint32_t prealarmHomeSec = 30U;
    bool armingRequiresAuth = false;
    bool motionDetectionEnabled = true;
    bool petRejectionEnabled = false;
    bool bypassFeatureEnabled = true;
    bool homeMotionEnabled = false;
    bool awayMotionEnabled = true;
    bool homeGlassBreakEnabled = false;
    bool awayGlassBreakEnabled = true;
    bool microphoneEnabled = true;
    int32_t whereAnnotationId = -1;
    std::string guardRoom;
    bool appConfigComplete = true;
    bool deviceReady = true;
    std::vector<uint8_t> epochKey;
    std::vector<uint8_t> masterKeyPhysical;
    std::vector<uint8_t> masterKeyStructure;
    std::vector<uint8_t> masterKeyControl;
    std::vector<uint8_t> fabricSecret;
    uint64_t version = 1ULL;
};

struct PendingInboundSub {
    bool active = false;
    uint64_t subId = 0;
    uint32_t timeoutSec = 120U;
    uint64_t targetDst = kWdmEndpointId;
    uint64_t guardNodeId = 0;
    WeaveConnection *con = NULL;
    GuardSettingsConfig pendingCfg;
    uint64_t pendingVer = 0;
    int notifyPart = 1;
};

struct SettingsFileStamp {
    time_t sec = 0;
    long nsec = 0;
    ino_t ino = 0;
    off_t size = 0;
    bool valid = false;

    bool operator!=(const SettingsFileStamp &other) const
    {
        return valid != other.valid || sec != other.sec || nsec != other.nsec ||
               ino != other.ino || size != other.size;
    }
};

static SettingsFileStamp StampFromStat(const struct stat &st)
{
    SettingsFileStamp s;
    s.sec = st.st_mtim.tv_sec;
    s.nsec = st.st_mtim.tv_nsec;
    s.ino = st.st_ino;
    s.size = st.st_size;
    s.valid = true;
    return s;
}

struct PendingDetectSub {
    uint64_t nodeId = 0;
    uint64_t subId = 0;
    uint32_t timeoutSec = 120U;
    uint64_t targetDst = kWdmEndpointId;
    GuardSettingsConfig cfg;
    uint64_t dataVer = 1ULL;
    int step = 0;
    ExchangeContext *ec = NULL;
};

static PendingDetectSub gPendingDetectSub;

static PendingInboundSub gPendingInboundSub;
static SettingsFileStamp gLastSettingsStamp;
static uint64_t gSettingsDataVersion = 1ULL;

static const uint32_t kGuardLiveTraits[] = {
    0x00000017U,
    0x00000019U,
    0x0000001cU,
    0x235a0201U, // AmbientMotionTrait (Flintstone)
    0x235a0301U,
    0x235a0303U,
    0x235a0305U,
    0x235a0306U,
    0x235a0307U,
    0x235a0801U,
    0x235a0c01U,
    0x235a0c02U,
    0x235a0c03U,
    0x235a2104U,
};

static const uint32_t kDetectLiveTraits[] = {
    0x00000017U, // DeviceIdentityTrait
    0x0000001cU, // BatteryPowerSourceTrait
    0x00000e07U, // TamperTrait
    0x235a0201U, // AmbientMotionTrait (Pinna)
    0x235a0205U, // DetectInstallationStateTrait (Pinna)
    0x235a020aU, // SecurityOpenCloseTrait (Pinna)
    0x235a0214U, // ButtonTrait (Pinna)
    0x235a2104U, // DeviceLocatedCapabilitiesTrait
};

static void WritePacketArrayJson(FILE *f, const std::vector<WdmPacketRecord> &items)
{
    fputs("[", f);
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (i > 0)
            fputs(", ", f);
        fprintf(f, "{\"seq\": %llu, \"ts_utc\": \"%s\", \"hex\": \"%s\"}",
                static_cast<unsigned long long>(items[i].seq),
                items[i].tsUtc.c_str(), items[i].hex.c_str());
    }
    fputs("]", f);
}

static void WritePacketDequeJson(FILE *f, const std::deque<WdmPacketRecord> &items)
{
    fputs("[", f);
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (i > 0)
            fputs(", ", f);
        fprintf(f, "{\"seq\": %llu, \"ts_utc\": \"%s\", \"hex\": \"%s\"}",
                static_cast<unsigned long long>(items[i].seq),
                items[i].tsUtc.c_str(), items[i].hex.c_str());
    }
    fputs("]", f);
}

static void ExtractWdmDataTraitKeys(PacketBuffer *payload, std::vector<std::string> &outKeys)
{
    outKeys.clear();
    if (!payload || payload->DataLength() == 0)
        return;

    TLVReader root;
    root.Init(payload);
    if (root.Next() != WEAVE_NO_ERROR || root.GetType() != kTLVType_Structure)
        return;
    TLVType rootType;
    if (root.EnterContainer(rootType) != WEAVE_NO_ERROR)
        return;

    while (root.Next() == WEAVE_NO_ERROR)
    {
        if (root.GetTag() != ContextTag(10) || root.GetType() != kTLVType_Array)
            continue;
        TLVType dataListType;
        if (root.EnterContainer(dataListType) != WEAVE_NO_ERROR)
            break;

        while (root.Next() == WEAVE_NO_ERROR)
        {
            if (root.GetType() != kTLVType_Structure)
                continue;
            TLVType elemType;
            if (root.EnterContainer(elemType) != WEAVE_NO_ERROR)
                continue;

            bool hasProfile = false;
            uint32_t profileId = 0;
            std::string subPath;
            bool hasData = false;

            while (root.Next() == WEAVE_NO_ERROR)
            {
                uint64_t etag = root.GetTag();
                if (etag == ContextTag(1) && root.GetType() == kTLVType_Path)
                {
                    TLVType pathType;
                    if (root.EnterContainer(pathType) == WEAVE_NO_ERROR)
                    {
                        int pIdx = 0;
                        while (root.Next() == WEAVE_NO_ERROR)
                        {
                            uint64_t ptag = root.GetTag();
                            if (pIdx == 0 && ptag == ContextTag(1) && root.GetType() == kTLVType_Structure)
                            {
                                TLVType instType;
                                if (root.EnterContainer(instType) == WEAVE_NO_ERROR)
                                {
                                    while (root.Next() == WEAVE_NO_ERROR)
                                    {
                                        if (root.GetTag() == ContextTag(2))
                                        {
                                            if (root.GetType() == kTLVType_UnsignedInteger)
                                            {
                                                if (root.Get(profileId) == WEAVE_NO_ERROR)
                                                    hasProfile = true;
                                            }
                                            else if (root.GetType() == kTLVType_Array)
                                            {
                                                TLVType profArrType;
                                                if (root.EnterContainer(profArrType) == WEAVE_NO_ERROR)
                                                {
                                                    if (root.Next() == WEAVE_NO_ERROR &&
                                                        root.GetType() == kTLVType_UnsignedInteger &&
                                                        root.Get(profileId) == WEAVE_NO_ERROR)
                                                    {
                                                        hasProfile = true;
                                                    }
                                                    root.ExitContainer(profArrType);
                                                }
                                            }
                                        }
                                    }
                                    root.ExitContainer(instType);
                                }
                            }
                            else if (IsContextTag(ptag))
                            {
                                char buf[24];
                                snprintf(buf, sizeof(buf), "/%u", static_cast<unsigned>(TagNumFromTag(ptag)));
                                subPath += buf;
                            }
                            pIdx++;
                        }
                        root.ExitContainer(pathType);
                    }
                }
                else if (etag == ContextTag(10))
                {
                    hasData = true;
                }
            }
            root.ExitContainer(elemType);

            if (hasProfile && hasData)
            {
                char keyBuf[64];
                snprintf(keyBuf, sizeof(keyBuf), "%08x%s", profileId, subPath.c_str());
                outKeys.push_back(std::string(keyBuf));
            }
        }
        root.ExitContainer(dataListType);
        break;
    }
    root.ExitContainer(rootType);
}

static void WriteLatestTraitPacketsJson(FILE *f, const std::map<std::string, WdmPacketRecord> &byTrait)
{
    std::map<uint64_t, const WdmPacketRecord *> bySeq;
    for (std::map<std::string, WdmPacketRecord>::const_iterator it = byTrait.begin(); it != byTrait.end(); ++it)
    {
        bySeq[it->second.seq] = &(it->second);
    }
    fputs("[", f);
    bool first = true;
    for (std::map<uint64_t, const WdmPacketRecord *>::const_iterator it = bySeq.begin(); it != bySeq.end(); ++it)
    {
        if (!first)
            fputs(", ", f);
        first = false;
        const WdmPacketRecord *rec = it->second;
        fprintf(f, "{\"seq\": %llu, \"ts_utc\": \"%s\", \"hex\": \"%s\"}",
                static_cast<unsigned long long>(rec->seq),
                rec->tsUtc.c_str(), rec->hex.c_str());
    }
    fputs("]", f);
}

static void WriteWdmLiveStateJson()
{
    const char *path = getenv("WYSE_WDM_STATE_PATH");
    if (!path || !*path || !gLiveState.active)
        return;

    std::string tmpPath = std::string(path) + ".tmp";
    FILE *f = fopen(tmpPath.c_str(), "wb");
    if (!f)
    {
        fprintf(stderr, "Failed to open %s for writing\n", tmpPath.c_str());
        return;
    }

    fprintf(f, "{\n");
    fprintf(f, "  \"guard_node_id\": \"%016llx\",\n", static_cast<unsigned long long>(gLiveState.guardNodeId));
    fprintf(f, "  \"service_endpoint_id\": \"%016llx\",\n", static_cast<unsigned long long>(gLiveState.serviceEndpointId));
    fprintf(f, "  \"subscription_id\": \"%016llx\",\n", static_cast<unsigned long long>(gLiveState.subscriptionId));
    fprintf(f, "  \"key_id\": \"0x%04x\",\n", static_cast<unsigned>(gLiveState.keyId));
    fprintf(f, "  \"timeout_sec\": %u,\n", gLiveState.timeoutSec);
    fprintf(f, "  \"subscribed_at_utc\": \"%s\",\n", gLiveState.subscribedAtUtc.c_str());
    fprintf(f, "  \"subscribe_req_hex\": \"%s\",\n", gLiveState.subscribeReqHex.c_str());
    if (gLiveState.lastNotifyUtc.empty())
        fprintf(f, "  \"last_notify_utc\": null,\n");
    else
        fprintf(f, "  \"last_notify_utc\": \"%s\",\n", gLiveState.lastNotifyUtc.c_str());
    if (gLiveState.lastKeepaliveUtc.empty())
        fprintf(f, "  \"last_keepalive_utc\": null,\n");
    else
        fprintf(f, "  \"last_keepalive_utc\": \"%s\",\n", gLiveState.lastKeepaliveUtc.c_str());
    fprintf(f, "  \"notify_count\": %llu,\n", static_cast<unsigned long long>(gLiveState.notifyCount));
    fprintf(f, "  \"keepalive_count\": %llu,\n", static_cast<unsigned long long>(gLiveState.keepaliveCount));
    fprintf(f, "  \"counter_sub_confirmed\": %s,\n", gLiveState.counterSubConfirmed ? "true" : "false");
    fprintf(f, "  \"initial_notifys\": ");
    WritePacketArrayJson(f, gLiveState.initialNotifys);
    fprintf(f, ",\n  \"latest_trait_packets\": ");
    WriteLatestTraitPacketsJson(f, gLiveState.latestTraitPackets);
    fprintf(f, ",\n  \"recent_deltas\": ");
    WritePacketDequeJson(f, gLiveState.recentDeltas);
    if (gLiveState.hasSettingsPush)
    {
        fprintf(f, ",\n  \"settings_push\": {\n");
        fprintf(f, "    \"pushed_at_utc\": \"%s\",\n", gLiveState.lastSettingsPushUtc.c_str());
        fprintf(f, "    \"ack_profile\": \"0x%08x\",\n", gLiveState.lastSettingsAckProfile);
        fprintf(f, "    \"ack_code\": \"0x%04x\",\n", static_cast<unsigned>(gLiveState.lastSettingsAckCode));
        fprintf(f, "    \"data_version\": %llu,\n", static_cast<unsigned long long>(gLiveState.settingsDataVersion));
        fprintf(f, "    \"pincodes_configured\": %s,\n", gLiveState.settingsPincodesConfigured ? "true" : "false");
        fprintf(f, "    \"config_done\": %s,\n", gLiveState.settingsConfigDone ? "true" : "false");
        fprintf(f, "    \"timezone_name\": \"%s\"\n", gLiveState.settingsTimezone.c_str());
        fprintf(f, "  }");
    }
    else
    {
        fprintf(f, ",\n  \"settings_push\": null");
    }
    fprintf(f, "\n}\n");

    if (fclose(f) != 0)
    {
        fprintf(stderr, "Failed to close %s\n", tmpPath.c_str());
        return;
    }
    chmod(tmpPath.c_str(), 0644);
    if (rename(tmpPath.c_str(), path) != 0)
    {
        fprintf(stderr, "Failed to rename %s -> %s\n", tmpPath.c_str(), path);
    }
}

static std::string GetStateDir();

static void WriteDetectsWdmStateJson()
{
    std::string outPath = GetStateDir() + "/detects-wdm-state.json";
    std::string tmpPath = outPath + ".tmp";
    FILE *f = fopen(tmpPath.c_str(), "wb");
    if (!f)
        return;

    fprintf(f, "{\n  \"detects\": {\n");
    bool first = true;
    for (std::map<uint64_t, DetectWdmState>::const_iterator it = gDetects.begin(); it != gDetects.end(); ++it)
    {
        const DetectWdmState &d = it->second;
        if (!first)
            fprintf(f, ",\n");
        first = false;
        fprintf(f, "    \"%016llx\": {\n", static_cast<unsigned long long>(d.nodeId));
        fprintf(f, "      \"node_id\": \"%016llx\",\n", static_cast<unsigned long long>(d.nodeId));
        fprintf(f, "      \"service_endpoint_id\": \"%016llx\",\n", static_cast<unsigned long long>(d.serviceEndpointId));
        fprintf(f, "      \"subscription_id\": \"%016llx\",\n", static_cast<unsigned long long>(d.subscriptionId));
        fprintf(f, "      \"key_id\": \"0x%04x\",\n", static_cast<unsigned>(d.keyId));
        fprintf(f, "      \"timeout_sec\": %u,\n", d.timeoutSec);
        fprintf(f, "      \"subscribed_at_utc\": \"%s\",\n", d.subscribedAtUtc.c_str());
        if (d.lastNotifyUtc.empty())
            fprintf(f, "      \"last_notify_utc\": null,\n");
        else
            fprintf(f, "      \"last_notify_utc\": \"%s\",\n", d.lastNotifyUtc.c_str());
        if (d.lastKeepaliveUtc.empty())
            fprintf(f, "      \"last_keepalive_utc\": null,\n");
        else
            fprintf(f, "      \"last_keepalive_utc\": \"%s\",\n", d.lastKeepaliveUtc.c_str());
        fprintf(f, "      \"notify_count\": %llu,\n", static_cast<unsigned long long>(d.notifyCount));
        fprintf(f, "      \"keepalive_count\": %llu,\n", static_cast<unsigned long long>(d.keepaliveCount));
        fprintf(f, "      \"counter_sub_confirmed\": %s,\n", d.counterSubConfirmed ? "true" : "false");
        fprintf(f, "      \"settings_ack_profile\": \"0x%08x\",\n", d.lastSettingsAckProfile);
        fprintf(f, "      \"settings_ack_code\": \"0x%04x\",\n", static_cast<unsigned>(d.lastSettingsAckCode));
        fprintf(f, "      \"subscribe_req_hex\": \"%s\",\n", d.subscribeReqHex.c_str());
        fprintf(f, "      \"initial_notifys\": ");
        WritePacketArrayJson(f, d.initialNotifys);
        fprintf(f, ",\n      \"latest_trait_packets\": ");
        WriteLatestTraitPacketsJson(f, d.latestTraitPackets);
        fprintf(f, ",\n      \"recent_deltas\": ");
        WritePacketDequeJson(f, d.recentDeltas);
        fprintf(f, "\n    }");
    }
    fprintf(f, "\n  }\n}\n");

    if (fclose(f) == 0)
    {
        chmod(tmpPath.c_str(), 0644);
        rename(tmpPath.c_str(), outPath.c_str());
    }
}

static std::string GetGuardSettingsPath()
{
    const char *envPath = getenv("WYSE_GUARD_SETTINGS_PATH");
    if (envPath && *envPath)
        return std::string(envPath);
    return std::string("/accounts/guard-settings.json");
}

static bool ExtractJsonString(const std::string &json, const char *key, std::string &out)
{
    std::string pattern = std::string("\"") + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos)
        return false;
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos)
        return false;
    pos = json.find_first_not_of(" \t\r\n", pos + 1);
    if (pos == std::string::npos || json[pos] != '"')
        return false;
    size_t endPos = json.find('"', pos + 1);
    if (endPos == std::string::npos)
        return false;
    out = json.substr(pos + 1, endPos - (pos + 1));
    return true;
}

static bool ExtractJsonInt64(const std::string &json, const char *key, int64_t &out)
{
    std::string pattern = std::string("\"") + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos)
        return false;
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos)
        return false;
    pos = json.find_first_not_of(" \t\r\n", pos + 1);
    if (pos == std::string::npos)
        return false;
    char *endPtr = NULL;
    long long parsed = strtoll(json.c_str() + pos, &endPtr, 10);
    if (endPtr == json.c_str() + pos)
        return false;
    out = static_cast<int64_t>(parsed);
    return true;
}

static bool ExtractJsonBool(const std::string &json, const char *key, bool &out)
{
    std::string pattern = std::string("\"") + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos)
        return false;
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos)
        return false;
    pos = json.find_first_not_of(" \t\r\n", pos + 1);
    if (pos == std::string::npos)
        return false;
    if (json.compare(pos, 4, "true") == 0)
    {
        out = true;
        return true;
    }
    if (json.compare(pos, 5, "false") == 0)
    {
        out = false;
        return true;
    }
    return false;
}

static bool HexToBytesExact(const std::string &hex, size_t expectedBytes, std::vector<uint8_t> &out)
{
    if (hex.size() != expectedBytes * 2U)
        return false;
    out.resize(expectedBytes);
    for (size_t i = 0; i < expectedBytes; ++i)
    {
        unsigned v = 0;
        if (sscanf(hex.c_str() + i * 2U, "%02x", &v) != 1)
        {
            out.clear();
            return false;
        }
        out[i] = static_cast<uint8_t>(v);
    }
    return true;
}

static bool HexToBytesAny(const std::string &hex, std::vector<uint8_t> &out)
{
    out.clear();
    if (hex.empty() || (hex.size() % 2U) != 0U)
        return hex.empty();
    size_t byteLen = hex.size() / 2U;
    out.resize(byteLen);
    for (size_t i = 0; i < byteLen; ++i)
    {
        unsigned v = 0;
        if (sscanf(hex.c_str() + i * 2U, "%02x", &v) != 1)
        {
            out.clear();
            return false;
        }
        out[i] = static_cast<uint8_t>(v);
    }
    return true;
}

static void ParseGuardUsersArray(const std::string &json, std::vector<GuardUserEntry> &usersOut)
{
    usersOut.clear();
    size_t keyPos = json.find("\"users\"");
    if (keyPos == std::string::npos)
        return;
    size_t arrStart = json.find('[', keyPos);
    if (arrStart == std::string::npos)
        return;

    int depth = 0;
    size_t arrEnd = std::string::npos;
    for (size_t i = arrStart; i < json.size(); ++i)
    {
        if (json[i] == '[')
            depth++;
        else if (json[i] == ']')
        {
            depth--;
            if (depth == 0)
            {
                arrEnd = i;
                break;
            }
        }
    }
    if (arrEnd == std::string::npos)
        return;

    size_t pos = arrStart + 1U;
    while (pos < arrEnd)
    {
        size_t objStart = json.find('{', pos);
        if (objStart == std::string::npos || objStart >= arrEnd)
            break;
        int objDepth = 0;
        size_t objEnd = std::string::npos;
        for (size_t i = objStart; i < arrEnd; ++i)
        {
            if (json[i] == '{')
                objDepth++;
            else if (json[i] == '}')
            {
                objDepth--;
                if (objDepth == 0)
                {
                    objEnd = i;
                    break;
                }
            }
        }
        if (objEnd == std::string::npos || objEnd > arrEnd)
            break;
        std::string obj = json.substr(objStart, objEnd - objStart + 1U);
        GuardUserEntry entry;
        entry.dictKey = static_cast<uint16_t>(usersOut.size() + 1U);
        int64_t dk = entry.dictKey;
        if (ExtractJsonInt64(obj, "dict_key", dk) && dk > 0 && dk <= 65535)
            entry.dictKey = static_cast<uint16_t>(dk);
        std::string uidHex;
        if (ExtractJsonString(obj, "user_id", uidHex) && !uidHex.empty())
            entry.userId = strtoull(uidHex.c_str(), NULL, 16);
        ExtractJsonString(obj, "pin", entry.pin);
        ExtractJsonBool(obj, "enabled", entry.enabled);
        if (!entry.pin.empty())
            usersOut.push_back(entry);
        pos = objEnd + 1U;
    }
}

static void ParseNfcTokensArray(const std::string &json, std::vector<NfcTokenEntry> &tokensOut)
{
    tokensOut.clear();
    size_t keyPos = json.find("\"nfc_tokens\"");
    if (keyPos == std::string::npos)
        return;
    size_t arrStart = json.find('[', keyPos);
    if (arrStart == std::string::npos)
        return;
    size_t arrEnd = json.find(']', arrStart);
    if (arrEnd == std::string::npos)
        return;

    size_t pos = arrStart + 1U;
    while (pos < arrEnd)
    {
        size_t objStart = json.find('{', pos);
        if (objStart == std::string::npos || objStart >= arrEnd)
            break;
        size_t objEnd = json.find('}', objStart);
        if (objEnd == std::string::npos || objEnd > arrEnd)
            break;
        std::string obj = json.substr(objStart, objEnd - objStart + 1U);
        NfcTokenEntry entry;
        entry.dictKey = static_cast<uint16_t>(tokensOut.size() + 1U);
        int64_t dk = entry.dictKey;
        if (ExtractJsonInt64(obj, "dict_key", dk) && dk > 0 && dk <= 65535)
            entry.dictKey = static_cast<uint16_t>(dk);
        std::string hex;
        if (ExtractJsonString(obj, "token_id", hex) && !hex.empty())
            entry.tokenId = strtoull(hex.c_str(), NULL, 16);
        if (ExtractJsonString(obj, "user_id", hex) && !hex.empty())
            entry.userId = strtoull(hex.c_str(), NULL, 16);
        ExtractJsonBool(obj, "enabled", entry.enabled);
        std::string keyHex;
        if (ExtractJsonString(obj, "public_key_hex", keyHex) && !keyHex.empty())
            HexToBytesAny(keyHex, entry.publicKey);
        if (entry.tokenId != 0ULL)
            tokensOut.push_back(entry);
        pos = objEnd + 1U;
    }
}

static void ParseDetectsArray(const std::string &json, std::vector<DetectSettingsEntry> &detectsOut)
{
    detectsOut.clear();
    size_t keyPos = json.find("\"detects\"");
    if (keyPos == std::string::npos)
        return;
    size_t arrStart = json.find('[', keyPos);
    if (arrStart == std::string::npos)
        return;

    int depth = 0;
    size_t arrEnd = std::string::npos;
    for (size_t i = arrStart; i < json.size(); ++i)
    {
        if (json[i] == '[')
            depth++;
        else if (json[i] == ']')
        {
            depth--;
            if (depth == 0)
            {
                arrEnd = i;
                break;
            }
        }
    }
    if (arrEnd == std::string::npos)
        return;

    size_t pos = arrStart + 1U;
    while (pos < arrEnd)
    {
        size_t objStart = json.find('{', pos);
        if (objStart == std::string::npos || objStart >= arrEnd)
            break;
        size_t objEnd = json.find('}', objStart);
        if (objEnd == std::string::npos || objEnd > arrEnd)
            break;
        std::string obj = json.substr(objStart, objEnd - objStart + 1U);
        DetectSettingsEntry entry;
        std::string nodeHex;
        if (ExtractJsonString(obj, "node_id", nodeHex) && !nodeHex.empty())
            entry.nodeId = strtoull(nodeHex.c_str(), NULL, 16);
        int64_t val = 0;
        if (ExtractJsonInt64(obj, "major_fixture_type", val) && val >= 0 && val <= 4)
            entry.majorFixtureType = static_cast<uint32_t>(val);
        if (ExtractJsonInt64(obj, "minor_fixture_type", val) && val >= 0 && val <= 20)
            entry.minorFixtureType = static_cast<uint32_t>(val);
        if (ExtractJsonInt64(obj, "where_id", val) && val >= -1 && val <= 65535)
            entry.whereAnnotationId = static_cast<int32_t>(val);
        ExtractJsonString(obj, "where_label", entry.whereLabel);
        ExtractJsonString(obj, "fixture_label", entry.fixtureLabel);
        ExtractJsonBool(obj, "quiet_open_enabled", entry.quietOpenEnabled);
        if (ExtractJsonInt64(obj, "pathlight_brightness", val) && val >= 1 && val <= 4)
            entry.pathlightBrightness = static_cast<uint32_t>(val);
        if (ExtractJsonInt64(obj, "chime_sound", val) && val >= 0 && val <= 2)
            entry.chimeSound = static_cast<uint32_t>(val);
        ExtractJsonBool(obj, "motion_enabled", entry.motionEnabled);
        ExtractJsonBool(obj, "home_enabled", entry.homeEnabled);
        ExtractJsonBool(obj, "away_enabled", entry.awayEnabled);
        if (entry.nodeId != 0ULL)
            detectsOut.push_back(entry);
        pos = objEnd + 1U;
    }
}

static DetectSettingsEntry FindDetectSettings(const GuardSettingsConfig &cfg, uint64_t nodeId)
{
    for (size_t i = 0; i < cfg.detects.size(); ++i)
    {
        if (cfg.detects[i].nodeId == nodeId)
            return cfg.detects[i];
    }
    DetectSettingsEntry defEntry;
    defEntry.nodeId = nodeId;
    return defEntry;
}

static bool LoadGuardSettings(const std::string &path, GuardSettingsConfig &out, SettingsFileStamp *stampOut = NULL)
{
    out = GuardSettingsConfig();
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
        return false;
    if (stampOut)
        *stampOut = StampFromStat(st);

    std::vector<uint8_t> rawBytes;
    if (!ReadBinaryFile(path, rawBytes))
        return false;
    std::string json(rawBytes.begin(), rawBytes.end());

    ExtractJsonString(json, "pin", out.pin);
    std::string userIdHex;
    if (ExtractJsonString(json, "user_id", userIdHex) && !userIdHex.empty())
        out.userId = strtoull(userIdHex.c_str(), NULL, 16);
    ParseGuardUsersArray(json, out.users);
    ParseDetectsArray(json, out.detects);
    ParseNfcTokensArray(json, out.nfcTokens);
    if (out.users.empty() && !out.pin.empty())
    {
        GuardUserEntry legacy;
        legacy.dictKey = 1U;
        legacy.userId = out.userId;
        legacy.pin = out.pin;
        legacy.enabled = true;
        out.users.push_back(legacy);
    }
    else if (!out.users.empty() && out.pin.empty())
    {
        out.pin = out.users[0].pin;
        out.userId = out.users[0].userId;
    }

    ExtractJsonString(json, "timezone_name", out.timezoneName);
    int64_t offMin = 0;
    if (ExtractJsonInt64(json, "utc_offset_minutes", offMin))
        out.utcOffsetMinutes = static_cast<int32_t>(offMin);
    int64_t val = 0;
    if (ExtractJsonInt64(json, "exit_allowance_sec", val) && val >= 0 && val <= 600)
        out.exitAllowanceSec = static_cast<uint32_t>(val);
    if (ExtractJsonInt64(json, "prealarm_away_sec", val) && val >= 0 && val <= 600)
        out.prealarmAwaySec = static_cast<uint32_t>(val);
    if (ExtractJsonInt64(json, "prealarm_home_sec", val) && val >= 0 && val <= 600)
        out.prealarmHomeSec = static_cast<uint32_t>(val);
    ExtractJsonBool(json, "arming_requires_auth", out.armingRequiresAuth);
    ExtractJsonBool(json, "motion_detection_enabled", out.motionDetectionEnabled);
    ExtractJsonBool(json, "pet_rejection_enabled", out.petRejectionEnabled);
    ExtractJsonBool(json, "bypass_feature_enabled", out.bypassFeatureEnabled);
    ExtractJsonBool(json, "home_motion_enabled", out.homeMotionEnabled);
    ExtractJsonBool(json, "away_motion_enabled", out.awayMotionEnabled);
    ExtractJsonBool(json, "home_glass_break_enabled", out.homeGlassBreakEnabled);
    ExtractJsonBool(json, "away_glass_break_enabled", out.awayGlassBreakEnabled);
    ExtractJsonBool(json, "microphone_enabled", out.microphoneEnabled);
    if (!out.microphoneEnabled)
    {
        out.homeGlassBreakEnabled = false;
        out.awayGlassBreakEnabled = false;
    }
    if (ExtractJsonInt64(json, "where_id", val) && val >= 0 && val <= 65535)
        out.whereAnnotationId = static_cast<int32_t>(val);
    ExtractJsonString(json, "guard_room", out.guardRoom);
    ExtractJsonBool(json, "app_configuration_complete", out.appConfigComplete);
    ExtractJsonBool(json, "device_ready", out.deviceReady);
    std::string keyHex;
    if (ExtractJsonString(json, "epoch_key_hex", keyHex))
        HexToBytesExact(keyHex, 32U, out.epochKey);
    if (ExtractJsonString(json, "master_key_physical_hex", keyHex))
        HexToBytesExact(keyHex, 32U, out.masterKeyPhysical);
    if (ExtractJsonString(json, "master_key_structure_hex", keyHex))
        HexToBytesExact(keyHex, 32U, out.masterKeyStructure);
    if (ExtractJsonString(json, "master_key_control_hex", keyHex))
        HexToBytesExact(keyHex, 32U, out.masterKeyControl);
    if (ExtractJsonString(json, "fabric_secret_hex", keyHex))
        HexToBytesExact(keyHex, 36U, out.fabricSecret);
    int64_t ver = 1;
    if (ExtractJsonInt64(json, "version", ver) && ver > 0)
        out.version = static_cast<uint64_t>(ver);

    out.valid = true;
    return true;
}

static void SyncDynamicDetectsFromConfig(const GuardSettingsConfig &cfg)
{
    std::set<uint64_t> nextIds;
    for (size_t i = 0; i < cfg.detects.size(); ++i)
    {
        if (cfg.detects[i].nodeId != 0ULL)
            nextIds.insert(cfg.detects[i].nodeId);
    }
    gDynamicDetectIds = nextIds;

    bool pruned = false;
    for (std::map<uint64_t, DetectWdmState>::iterator it = gDetects.begin(); it != gDetects.end();)
    {
        if (nextIds.count(it->first) == 0)
        {
            gDetects.erase(it++);
            pruned = true;
        }
        else
        {
            ++it;
        }
    }
    if (pruned)
        WriteDetectsWdmStateJson();
}

static WEAVE_ERROR BeginServiceDataElement(TLVWriter &writer, uint32_t profileId, uint64_t resId, uint64_t dataVer,
                                           TLVType &elContainer, TLVType &dataContainer)
{
    TLVType pathContainer = kTLVType_NotSpecified;
    TLVType instContainer = kTLVType_NotSpecified;
    WEAVE_ERROR err = writer.StartContainer(AnonymousTag, kTLVType_Structure, elContainer);
    SuccessOrExit(err);
    err = writer.StartContainer(ContextTag(1), kTLVType_Path, pathContainer);
    SuccessOrExit(err);
    err = writer.StartContainer(ContextTag(1), kTLVType_Structure, instContainer);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(1), resId);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(2), profileId);
    SuccessOrExit(err);
    err = writer.EndContainer(instContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(pathContainer);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(2), dataVer);
    SuccessOrExit(err);
    err = writer.StartContainer(ContextTag(10), kTLVType_Structure, dataContainer);
    SuccessOrExit(err);
exit:
    return err;
}

static WEAVE_ERROR WriteEmptyDictServiceTrait(TLVWriter &writer, uint32_t profileId, uint64_t guardNodeId,
                                              uint64_t dataVer, size_t &traitCountOut)
{
    TLVType elContainer = kTLVType_NotSpecified;
    TLVType dataContainer = kTLVType_NotSpecified;
    TLVType dictContainer = kTLVType_NotSpecified;
    WEAVE_ERROR err = BeginServiceDataElement(writer, profileId, guardNodeId, dataVer, elContainer, dataContainer);
    SuccessOrExit(err);
    err = writer.StartContainer(ContextTag(1), kTLVType_Structure, dictContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(dictContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(dataContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(elContainer);
    SuccessOrExit(err);
    traitCountOut++;
exit:
    return err;
}

class SettingsGroupKeyStore : public nl::Weave::Profiles::Security::AppKeys::GroupKeyStoreBase
{
public:
    typedef nl::Weave::Profiles::Security::AppKeys::WeaveGroupKey WeaveGroupKey;

    SettingsGroupKeyStore()
    {
        Init();
    }

    ~SettingsGroupKeyStore()
    {
        Clear();
    }

    WEAVE_ERROR RetrieveGroupKey(uint32_t keyId, WeaveGroupKey &key) __OVERRIDE
    {
        std::map<uint32_t, WeaveGroupKey>::const_iterator it = mKeys.find(keyId);
        if (it == mKeys.end())
            return WEAVE_ERROR_KEY_NOT_FOUND;
        key = it->second;
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR StoreGroupKey(const WeaveGroupKey &key) __OVERRIDE
    {
        mKeys[key.KeyId] = key;
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR DeleteGroupKey(uint32_t keyId) __OVERRIDE
    {
        std::map<uint32_t, WeaveGroupKey>::iterator it = mKeys.find(keyId);
        if (it != mKeys.end())
        {
            nl::Weave::Crypto::ClearSecretData(it->second.Key, sizeof(it->second.Key));
            mKeys.erase(it);
        }
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR DeleteGroupKeysOfAType(uint32_t keyType) __OVERRIDE
    {
        for (std::map<uint32_t, WeaveGroupKey>::iterator it = mKeys.begin(); it != mKeys.end();)
        {
            if (WeaveKeyId::GetType(it->first) == keyType)
            {
                nl::Weave::Crypto::ClearSecretData(it->second.Key, sizeof(it->second.Key));
                mKeys.erase(it++);
            }
            else
            {
                ++it;
            }
        }
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR EnumerateGroupKeys(uint32_t keyType, uint32_t *keyIds, uint8_t keyIdsArraySize, uint8_t &keyCount) __OVERRIDE
    {
        keyCount = 0;
        for (std::map<uint32_t, WeaveGroupKey>::const_iterator it = mKeys.begin(); it != mKeys.end(); ++it)
        {
            if (WeaveKeyId::GetType(it->first) == keyType)
            {
                if (keyCount >= keyIdsArraySize)
                    return WEAVE_ERROR_BUFFER_TOO_SMALL;
                keyIds[keyCount++] = it->first;
            }
        }
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR Clear(void) __OVERRIDE
    {
        for (std::map<uint32_t, WeaveGroupKey>::iterator it = mKeys.begin(); it != mKeys.end(); ++it)
        {
            nl::Weave::Crypto::ClearSecretData(it->second.Key, sizeof(it->second.Key));
        }
        mKeys.clear();
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR GetCurrentUTCTime(uint32_t &utcTime) __OVERRIDE
    {
        utcTime = static_cast<uint32_t>(time(NULL));
        return WEAVE_NO_ERROR;
    }

    void PopulateFromConfig(const GuardSettingsConfig &cfg)
    {
        Clear();
        if (cfg.fabricSecret.size() == 36U)
        {
            WeaveGroupKey fs;
            memset(&fs, 0, sizeof(fs));
            fs.KeyId = WeaveKeyId::kFabricSecret;
            fs.KeyLen = 36U;
            memcpy(fs.Key, cfg.fabricSecret.data(), 36U);
            mKeys[fs.KeyId] = fs;
            nl::Weave::Crypto::ClearSecretData(fs.Key, sizeof(fs.Key));
        }
        if (cfg.epochKey.size() == 32U)
        {
            WeaveGroupKey ek;
            memset(&ek, 0, sizeof(ek));
            ek.KeyId = WeaveKeyId::MakeEpochKeyId(1U);
            ek.KeyLen = 32U;
            ek.StartTime = 1700000000U;
            memcpy(ek.Key, cfg.epochKey.data(), 32U);
            mKeys[ek.KeyId] = ek;
            nl::Weave::Crypto::ClearSecretData(ek.Key, sizeof(ek.Key));
        }
        struct MkEntry {
            uint8_t shortId;
            uint32_t globalId;
            const std::vector<uint8_t> *key;
        };
        const MkEntry mks[] = {
            { 1U, 0x235a0001U, &cfg.masterKeyPhysical },
            { 2U, 0x235a0002U, &cfg.masterKeyStructure },
            { 4U, 0x235a0004U, &cfg.masterKeyControl },
        };
        for (size_t i = 0; i < sizeof(mks) / sizeof(mks[0]); ++i)
        {
            if (mks[i].key->size() == 32U)
            {
                WeaveGroupKey mk;
                memset(&mk, 0, sizeof(mk));
                mk.KeyId = WeaveKeyId::MakeAppGroupMasterKeyId(mks[i].shortId);
                mk.KeyLen = 32U;
                mk.GlobalId = mks[i].globalId;
                memcpy(mk.Key, mks[i].key->data(), 32U);
                mKeys[mk.KeyId] = mk;
                nl::Weave::Crypto::ClearSecretData(mk.Key, sizeof(mk.Key));
            }
        }
        OnEpochKeysChange();
    }

protected:
    WEAVE_ERROR RetrieveLastUsedEpochKeyId(void) __OVERRIDE
    {
        LastUsedEpochKeyId = WeaveKeyId::MakeEpochKeyId(1U);
        return WEAVE_NO_ERROR;
    }

    WEAVE_ERROR StoreLastUsedEpochKeyId(void) __OVERRIDE
    {
        return WEAVE_NO_ERROR;
    }

private:
    std::map<uint32_t, WeaveGroupKey> mKeys;
};

static WEAVE_ERROR WriteApplicationKeysTrait(TLVWriter &writer, uint64_t targetNodeId, const GuardSettingsConfig &cfg,
                                           uint64_t dataVer, size_t &traitCountOut)
{
    if (cfg.epochKey.size() != 32 || cfg.masterKeyPhysical.size() != 32 ||
        cfg.masterKeyStructure.size() != 32 || cfg.masterKeyControl.size() != 32)
        return WEAVE_NO_ERROR;

    TLVType elContainer = kTLVType_NotSpecified;
    TLVType dataContainer = kTLVType_NotSpecified;
    TLVType epochArr = kTLVType_NotSpecified;
    TLVType epochItem = kTLVType_NotSpecified;
    TLVType masterArr = kTLVType_NotSpecified;

    WEAVE_ERROR err = BeginServiceDataElement(writer, 0x0000001dU, targetNodeId, dataVer, elContainer, dataContainer);
    SuccessOrExit(err);

    err = writer.StartContainer(ContextTag(1), kTLVType_Array, epochArr);
    SuccessOrExit(err);
    err = writer.StartContainer(AnonymousTag, kTLVType_Structure, epochItem);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(1), static_cast<uint32_t>(1U));
    SuccessOrExit(err);
    err = writer.Put(ContextTag(2), static_cast<int64_t>(1700000000000LL));
    SuccessOrExit(err);
    err = writer.PutBytes(ContextTag(3), cfg.epochKey.data(), static_cast<uint32_t>(cfg.epochKey.size()));
    SuccessOrExit(err);
    err = writer.EndContainer(epochItem);
    SuccessOrExit(err);
    err = writer.EndContainer(epochArr);
    SuccessOrExit(err);

    {
        struct MasterKeySpec {
            uint32_t globalId;
            uint32_t shortId;
            const std::vector<uint8_t> *key;
        };
        const MasterKeySpec masterSpecs[] = {
            { 0x235a0001U, 1U, &cfg.masterKeyPhysical },
            { 0x235a0002U, 2U, &cfg.masterKeyStructure },
            { 0x235a0004U, 4U, &cfg.masterKeyControl },
        };
        err = writer.StartContainer(ContextTag(2), kTLVType_Array, masterArr);
        SuccessOrExit(err);
        for (size_t mi = 0; mi < sizeof(masterSpecs) / sizeof(masterSpecs[0]); ++mi)
        {
            TLVType mkItem = kTLVType_NotSpecified;
            err = writer.StartContainer(AnonymousTag, kTLVType_Structure, mkItem);
            SuccessOrExit(err);
            err = writer.Put(ContextTag(1), masterSpecs[mi].globalId);
            SuccessOrExit(err);
            err = writer.Put(ContextTag(2), masterSpecs[mi].shortId);
            SuccessOrExit(err);
            err = writer.PutBytes(ContextTag(3), masterSpecs[mi].key->data(),
                                  static_cast<uint32_t>(masterSpecs[mi].key->size()));
            SuccessOrExit(err);
            err = writer.EndContainer(mkItem);
            SuccessOrExit(err);
        }
        err = writer.EndContainer(masterArr);
        SuccessOrExit(err);
    }

    err = writer.EndContainer(dataContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(elContainer);
    SuccessOrExit(err);
    traitCountOut++;

exit:
    return err;
}

static bool IsSupportedWhereSpokenId(int whereId)
{
    switch (whereId)
    {
    case 0:  // Entryway
    case 1:  // Basement
    case 2:  // Hallway
    case 3:  // Den
    case 4:  // Attic
    case 5:  // Master Bedroom
    case 6:  // Downstairs
    case 7:  // Garage
    case 8:  // Kids Room
    case 9:  // Bathroom
    case 10: // Kitchen
    case 11: // Family Room
    case 12: // Living Room
    case 13: // Bedroom
    case 14: // Office
    case 15: // Upstairs
    case 16: // Dining Room
    case 21: // Guest House
    case 22: // Shed
    case 26: // Guest Room
        return true;
    default:
        return false;
    }
}

static uint64_t ResolveFixtureSpokenAnnotationId(const DetectSettingsEntry &dcfg)
{
    std::string low;
    low.reserve(dcfg.fixtureLabel.size());
    for (size_t i = 0; i < dcfg.fixtureLabel.size(); ++i)
    {
        unsigned char ch = static_cast<unsigned char>(dcfg.fixtureLabel[i]);
        low.push_back(static_cast<char>(std::tolower(ch)));
    }

    if (low.find("front") != std::string::npos && low.find("door") != std::string::npos)
        return 0x01008001ULL; // PREDEFINED_ANNOTATION_FIXTURE_FRONT_DOOR
    if (low.find("back") != std::string::npos && low.find("door") != std::string::npos)
        return 0x01008000ULL; // PREDEFINED_ANNOTATION_FIXTURE_BACK_DOOR
    if (low.find("side") != std::string::npos && low.find("door") != std::string::npos)
        return 0x01008002ULL; // PREDEFINED_ANNOTATION_FIXTURE_SIDE_DOOR
    if (low.find("closet") != std::string::npos)
        return 0x01000019ULL; // PREDEFINED_ANNOTATION_FIXTURE_CLOSET_DOOR
    if (low.find("patio") != std::string::npos)
        return 0x01000018ULL; // PREDEFINED_ANNOTATION_FIXTURE_PATIO_DOOR
    if (low.find("deck") != std::string::npos)
        return 0x01000017ULL; // PREDEFINED_ANNOTATION_FIXTURE_DECK_DOOR
    if (low.find("garage") != std::string::npos && low.find("door") != std::string::npos)
        return 0x01000007ULL; // PREDEFINED_ANNOTATION_FIXTURE_GARAGE_DOOR

    if (dcfg.majorFixtureType == 1U && IsSupportedWhereSpokenId(dcfg.whereAnnotationId))
        return 0x01000000ULL | static_cast<uint64_t>(dcfg.whereAnnotationId); // <Room> Door
    if (dcfg.majorFixtureType == 2U && IsSupportedWhereSpokenId(dcfg.whereAnnotationId))
        return 0x01010000ULL | static_cast<uint64_t>(dcfg.whereAnnotationId); // <Room> Window

    return 0xFFFFFFFFULL;
}

static WEAVE_ERROR WriteDetectLocatedSettingsTrait(TLVWriter &writer, uint64_t detectNodeId,
                                                 const DetectSettingsEntry &dcfg, uint64_t dataVer,
                                                 size_t &traitCountOut)
{
    TLVType elContainer = kTLVType_NotSpecified;
    TLVType dataContainer = kTLVType_NotSpecified;
    TLVType fixContainer = kTLVType_NotSpecified;
    const bool hasWhere = (dcfg.whereAnnotationId >= 0);
    const bool hasWhereSpoken = IsSupportedWhereSpokenId(dcfg.whereAnnotationId);
    const uint64_t fixtureSpokenId = ResolveFixtureSpokenAnnotationId(dcfg);
    const bool hasFixtureSpoken = (fixtureSpokenId != 0xFFFFFFFFULL);

    uint8_t whereRid[10];
    if (hasWhere)
    {
        LittleEndian::Put16(whereRid, 7U); // RESOURCE_TYPE_ANNOTATION = 7
        LittleEndian::Put64(whereRid + 2, static_cast<uint64_t>(dcfg.whereAnnotationId));
    }
    uint8_t fixtureRid[10];
    if (hasFixtureSpoken)
    {
        LittleEndian::Put16(fixtureRid, 7U); // RESOURCE_TYPE_ANNOTATION = 7
        LittleEndian::Put64(fixtureRid + 2, fixtureSpokenId);
    }

    WEAVE_ERROR err = BeginServiceDataElement(writer, 0x235a2103U, detectNodeId, dataVer, elContainer, dataContainer);
    SuccessOrExit(err);
    if (hasWhere)
    {
        err = writer.PutBytes(ContextTag(2), whereRid, sizeof(whereRid));
        SuccessOrExit(err);
    }
    if (hasFixtureSpoken)
    {
        err = writer.PutBytes(ContextTag(3), fixtureRid, sizeof(fixtureRid));
        SuccessOrExit(err);
    }
    err = writer.StartContainer(ContextTag(4), kTLVType_Structure, fixContainer);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(1), dcfg.majorFixtureType);
    SuccessOrExit(err);
    if (dcfg.majorFixtureType == 1U)
    {
        uint32_t minor = (dcfg.minorFixtureType >= 1U && dcfg.minorFixtureType <= 6U) ? dcfg.minorFixtureType : 2U;
        err = writer.Put(ContextTag(2), minor);
        SuccessOrExit(err);
    }
    else if (dcfg.majorFixtureType == 2U)
    {
        uint32_t minor = (dcfg.minorFixtureType >= 1U && dcfg.minorFixtureType <= 9U) ? dcfg.minorFixtureType : 1U;
        err = writer.Put(ContextTag(3), minor);
        SuccessOrExit(err);
    }
    else if (dcfg.majorFixtureType == 3U)
    {
        uint32_t minor = (dcfg.minorFixtureType >= 1U && dcfg.minorFixtureType <= 3U) ? dcfg.minorFixtureType : 1U;
        err = writer.Put(ContextTag(4), minor);
        SuccessOrExit(err);
    }
    else if (dcfg.majorFixtureType == 4U)
    {
        err = writer.Put(ContextTag(5), static_cast<uint32_t>(1U));
        SuccessOrExit(err);
    }
    err = writer.EndContainer(fixContainer);
    SuccessOrExit(err);
    if (!dcfg.whereLabel.empty())
    {
        err = writer.PutString(ContextTag(5), dcfg.whereLabel.c_str());
        SuccessOrExit(err);
    }
    if (hasWhereSpoken)
    {
        TLVType whereSpokenArr = kTLVType_NotSpecified;
        err = writer.StartContainer(ContextTag(6), kTLVType_Array, whereSpokenArr);
        SuccessOrExit(err);
        err = writer.PutBytes(AnonymousTag, whereRid, sizeof(whereRid));
        SuccessOrExit(err);
        err = writer.EndContainer(whereSpokenArr);
        SuccessOrExit(err);
    }
    if (!dcfg.fixtureLabel.empty())
    {
        err = writer.PutString(ContextTag(7), dcfg.fixtureLabel.c_str());
        SuccessOrExit(err);
    }
    if (hasFixtureSpoken)
    {
        TLVType fixtureSpokenArr = kTLVType_NotSpecified;
        err = writer.StartContainer(ContextTag(8), kTLVType_Array, fixtureSpokenArr);
        SuccessOrExit(err);
        err = writer.PutBytes(AnonymousTag, fixtureRid, sizeof(fixtureRid));
        SuccessOrExit(err);
        err = writer.EndContainer(fixtureSpokenArr);
        SuccessOrExit(err);
    }
    err = writer.EndContainer(dataContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(elContainer);
    SuccessOrExit(err);
    traitCountOut++;

exit:
    return err;
}

static WEAVE_ERROR BuildDetectSettingsNotification(PacketBuffer *buf, uint64_t subId, uint64_t detectNodeId,
                                                   const GuardSettingsConfig &cfg, uint64_t dataVer,
                                                   size_t &traitCountOut, int part = 0)
{
    TLVWriter writer;
    TLVType rootContainer = kTLVType_NotSpecified;
    TLVType dataListContainer = kTLVType_NotSpecified;
    traitCountOut = 0;

    writer.Init(buf);
    writer.ImplicitProfileId = kWeaveProfile_DictionaryKey;

    WEAVE_ERROR err = writer.StartContainer(AnonymousTag, kTLVType_Structure, rootContainer);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(1), subId);
    SuccessOrExit(err);
    err = writer.StartContainer(ContextTag(10), kTLVType_Array, dataListContainer);
    SuccessOrExit(err);

    if (part == 0)
    {
        err = WriteApplicationKeysTrait(writer, detectNodeId, cfg, dataVer, traitCountOut);
        SuccessOrExit(err);
    }

    {
        const DetectSettingsEntry dcfg = FindDetectSettings(cfg, detectNodeId);
        if (part == 0 || part == 3)
        {
            err = WriteDetectLocatedSettingsTrait(writer, detectNodeId, dcfg, dataVer, traitCountOut);
            SuccessOrExit(err);

            // 0x235a020b AmbientMotionSettingsTrait (Tag 1 = bool enable_detection)
            // WALL sensors always use motion; WINDOW sensors are open/close only; DOOR respects user toggle.
            const bool effectiveMotionEnabled =
                (dcfg.majorFixtureType == 3U) ? true : ((dcfg.majorFixtureType == 2U) ? false : dcfg.motionEnabled);
            TLVType amEnElContainer = kTLVType_NotSpecified;
            TLVType amEnDataContainer = kTLVType_NotSpecified;
            err = BeginServiceDataElement(writer, 0x235a020bU, detectNodeId, dataVer, amEnElContainer, amEnDataContainer);
            SuccessOrExit(err);
            err = writer.PutBoolean(ContextTag(1), effectiveMotionEnabled && cfg.motionDetectionEnabled);
            SuccessOrExit(err);
            err = writer.EndContainer(amEnDataContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(amEnElContainer);
            SuccessOrExit(err);
            traitCountOut++;
        }

        // 0x235a0211 SecurityOpenCloseSettingsTrait (Tag 1 = bool bypass_enabled / Quiet Open)
        // 0x235a020f PathlightSettingsTrait (1=OFF, 2=LOW, 3=MEDIUM, 4=HIGH)
        // 0x235a0204 AmbientMotionAlgoSettingsTrait (1=NORMAL, 2=IGNORE_SMALL_DOG)
        if (part == 1 || part == 3)
        {
            TLVType ocElContainer = kTLVType_NotSpecified;
            TLVType ocDataContainer = kTLVType_NotSpecified;
            err = BeginServiceDataElement(writer, 0x235a0211U, detectNodeId, dataVer, ocElContainer, ocDataContainer);
            SuccessOrExit(err);
            err = writer.PutBoolean(ContextTag(1), (dcfg.majorFixtureType != 3U) && dcfg.quietOpenEnabled && cfg.bypassFeatureEnabled);
            SuccessOrExit(err);
            err = writer.EndContainer(ocDataContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(ocElContainer);
            SuccessOrExit(err);
            traitCountOut++;

            TLVType plElContainer = kTLVType_NotSpecified;
            TLVType plDataContainer = kTLVType_NotSpecified;
            uint32_t plBrightness = (dcfg.majorFixtureType == 2U)
                                        ? 1U
                                        : ((dcfg.pathlightBrightness >= 1U && dcfg.pathlightBrightness <= 4U)
                                               ? dcfg.pathlightBrightness
                                               : 2U);
            err = BeginServiceDataElement(writer, 0x235a020fU, detectNodeId, dataVer, plElContainer, plDataContainer);
            SuccessOrExit(err);
            err = writer.Put(ContextTag(1), plBrightness);
            SuccessOrExit(err);
            err = writer.EndContainer(plDataContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(plElContainer);
            SuccessOrExit(err);
            traitCountOut++;

            TLVType amElContainer = kTLVType_NotSpecified;
            TLVType amDataContainer = kTLVType_NotSpecified;
            uint32_t amMode = cfg.petRejectionEnabled ? 2U : 1U;
            err = BeginServiceDataElement(writer, 0x235a0204U, detectNodeId, dataVer, amElContainer, amDataContainer);
            SuccessOrExit(err);
            err = writer.Put(ContextTag(1), amMode);
            SuccessOrExit(err);
            err = writer.EndContainer(amDataContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(amElContainer);
            SuccessOrExit(err);
            traitCountOut++;
        }
    }

    err = writer.EndContainer(dataListContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(rootContainer);
    SuccessOrExit(err);
    err = writer.Finalize();

exit:
    return err;
}

static const size_t kDetectsPerSettingsPart = 4U;

static int GetServiceSettingsPartCount(const GuardSettingsConfig &cfg)
{
    std::set<uint64_t> activePeerIds;
    for (size_t di = 0; di < cfg.detects.size(); ++di)
    {
        if (cfg.detects[di].nodeId != 0ULL)
            activePeerIds.insert(cfg.detects[di].nodeId);
    }
    if (activePeerIds.size() <= kDetectsPerSettingsPart)
        return 4;
    const size_t extra = activePeerIds.size() - kDetectsPerSettingsPart;
    return 4 + static_cast<int>((extra + kDetectsPerSettingsPart - 1U) / kDetectsPerSettingsPart);
}

static WEAVE_ERROR BuildServiceSettingsNotification(PacketBuffer *buf, uint64_t subId, uint64_t guardNodeId,
                                                   const GuardSettingsConfig &cfg, uint64_t dataVer, size_t &traitCountOut,
                                                   int part = 0)
{
    TLVWriter writer;
    TLVType rootContainer = kTLVType_NotSpecified;
    TLVType dataListContainer = kTLVType_NotSpecified;
    traitCountOut = 0;

    std::vector<GuardUserEntry> activeUsers;
    for (size_t ui = 0; ui < cfg.users.size(); ++ui)
    {
        if (cfg.users[ui].pin.size() >= 4U && cfg.users[ui].pin.size() <= 8U)
            activeUsers.push_back(cfg.users[ui]);
    }

    std::set<uint64_t> activePeerIds;
    for (size_t di = 0; di < cfg.detects.size(); ++di)
    {
        if (cfg.detects[di].nodeId != 0ULL)
            activePeerIds.insert(cfg.detects[di].nodeId);
    }

    writer.Init(buf);
    writer.ImplicitProfileId = kWeaveProfile_DictionaryKey;

    WEAVE_ERROR err = writer.StartContainer(AnonymousTag, kTLVType_Structure, rootContainer);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(1), subId);
    SuccessOrExit(err);
    err = writer.StartContainer(ContextTag(10), kTLVType_Array, dataListContainer);
    SuccessOrExit(err);

    if (part == 0 || part == 1)
    {
    err = WriteApplicationKeysTrait(writer, guardNodeId, cfg, dataVer, traitCountOut);
    SuccessOrExit(err);

    if (!activeUsers.empty())
    {
        if (cfg.fabricSecret.size() != 36U || cfg.epochKey.size() != 32U || cfg.masterKeyPhysical.size() != 32U)
        {
            printf("WDM skipping UserPincodesSettingsTrait: missing fabric_secret_hex or app keys\n");
            fflush(stdout);
        }
        else
        {
            SettingsGroupKeyStore ks;
            ks.PopulateFromConfig(cfg);

            const uint32_t passKeyId = WeaveKeyId::MakeAppRotatingKeyId(
                WeaveKeyId::kClientRootKey,
                WeaveKeyId::MakeEpochKeyId(1U),
                WeaveKeyId::MakeAppGroupMasterKeyId(1U),
                false);

            TLVType elContainer = kTLVType_NotSpecified;
            TLVType dataContainer = kTLVType_NotSpecified;
            TLVType dictContainer = kTLVType_NotSpecified;

            err = BeginServiceDataElement(writer, 0x00000e01U, guardNodeId, dataVer, elContainer, dataContainer);
            SuccessOrExit(err);
            err = writer.StartContainer(ContextTag(1), kTLVType_Structure, dictContainer);
            SuccessOrExit(err);

            for (size_t ui = 0; ui < activeUsers.size(); ++ui)
            {
                const GuardUserEntry &usr = activeUsers[ui];
                uint32_t passNonce = (static_cast<uint32_t>(dataVer & 0xffffffffULL) ^ 0x5A3C96A5U) + usr.dictKey;
                if (passNonce == 0U)
                    passNonce = 1U;

                uint8_t encPin[nl::Weave::Profiles::Security::Passcodes::kPasscodeMaxEncryptedLen];
                size_t encPinLen = 0U;
                err = nl::Weave::Profiles::Security::Passcodes::EncryptPasscode(
                    nl::Weave::Profiles::Security::Passcodes::kPasscode_Config2,
                    passKeyId,
                    passNonce,
                    reinterpret_cast<const uint8_t *>(usr.pin.data()),
                    usr.pin.size(),
                    encPin,
                    sizeof(encPin),
                    encPinLen,
                    &ks);
                SuccessOrExit(err);

                uint8_t decPin[nl::Weave::Profiles::Security::Passcodes::kPasscodePaddedLen];
                size_t decPinLen = 0U;
                WEAVE_ERROR decErr = nl::Weave::Profiles::Security::Passcodes::DecryptPasscode(
                    encPin,
                    encPinLen,
                    decPin,
                    sizeof(decPin),
                    decPinLen,
                    &ks);
                bool decOk = (decErr == WEAVE_NO_ERROR && decPinLen == usr.pin.size() &&
                              memcmp(decPin, usr.pin.data(), decPinLen) == 0);
                nl::Weave::Crypto::ClearSecretData(decPin, sizeof(decPin));
                VerifyOrExit(decOk, err = (decErr != WEAVE_NO_ERROR ? decErr : WEAVE_ERROR_INTEGRITY_CHECK_FAILED));

                TLVType entryContainer = kTLVType_NotSpecified;
                uint8_t userResBuf[10];
                err = writer.StartContainer(ProfileTag(kWeaveProfile_DictionaryKey, static_cast<uint32_t>(usr.dictKey)),
                                            kTLVType_Structure, entryContainer);
                SuccessOrExit(err);
                LittleEndian::Put16(userResBuf, 2U); // RESOURCE_TYPE_USER = 2
                LittleEndian::Put64(userResBuf + 2, usr.userId);
                err = writer.PutBytes(ContextTag(1), userResBuf, sizeof(userResBuf));
                SuccessOrExit(err);
                err = writer.PutBytes(ContextTag(2), encPin, static_cast<uint32_t>(encPinLen));
                SuccessOrExit(err);
                err = writer.PutBoolean(ContextTag(3), usr.enabled);
                SuccessOrExit(err);
                err = writer.EndContainer(entryContainer);
                SuccessOrExit(err);
                nl::Weave::Crypto::ClearSecretData(encPin, sizeof(encPin));
            }

            err = writer.EndContainer(dictContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(dataContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(elContainer);
            SuccessOrExit(err);
            traitCountOut++;

            printf("WDM pincode encrypted count=%zu config=2 keyId=0x%08x self_verify=ok\n",
                   activeUsers.size(), passKeyId);
            fflush(stdout);
        }
    }

    if (!activeUsers.empty())
    {
        TLVType schedElContainer = kTLVType_NotSpecified;
        TLVType schedDataContainer = kTLVType_NotSpecified;
        TLVType schedDictContainer = kTLVType_NotSpecified;

        err = BeginServiceDataElement(writer, 0x00000d02U, guardNodeId, dataVer, schedElContainer, schedDataContainer);
        SuccessOrExit(err);
        err = writer.StartContainer(ContextTag(1), kTLVType_Structure, schedDictContainer);
        SuccessOrExit(err);

        for (size_t ui = 0; ui < activeUsers.size(); ++ui)
        {
            const GuardUserEntry &usr = activeUsers[ui];
            TLVType schedEntryContainer = kTLVType_NotSpecified;
            TLVType dailyArr = kTLVType_NotSpecified;
            TLVType timeboxArr = kTLVType_NotSpecified;
            uint8_t schedUserBuf[10];

            err = writer.StartContainer(ProfileTag(kWeaveProfile_DictionaryKey, static_cast<uint32_t>(usr.dictKey)),
                                        kTLVType_Structure, schedEntryContainer);
            SuccessOrExit(err);

            LittleEndian::Put16(schedUserBuf, 2U); // RESOURCE_TYPE_USER = 2
            LittleEndian::Put64(schedUserBuf + 2, usr.userId);
            err = writer.PutBytes(ContextTag(1), schedUserBuf, sizeof(schedUserBuf));
            SuccessOrExit(err);

            err = writer.StartContainer(ContextTag(2), kTLVType_Array, dailyArr);
            SuccessOrExit(err);
            err = writer.EndContainer(dailyArr);
            SuccessOrExit(err);

            err = writer.StartContainer(ContextTag(3), kTLVType_Array, timeboxArr);
            SuccessOrExit(err);
            err = writer.EndContainer(timeboxArr);
            SuccessOrExit(err);

            err = writer.EndContainer(schedEntryContainer);
            SuccessOrExit(err);
        }

        err = writer.EndContainer(schedDictContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(schedDataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(schedElContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }
    else
    {
        err = WriteEmptyDictServiceTrait(writer, 0x00000d02U, guardNodeId, dataVer, traitCountOut);
        SuccessOrExit(err);
    }
    if (activePeerIds.empty())
    {
        err = WriteEmptyDictServiceTrait(writer, 0x00001301U, guardNodeId, dataVer, traitCountOut);
        SuccessOrExit(err);
    }
    else
    {
        TLVType peerElContainer = kTLVType_NotSpecified;
        TLVType peerDataContainer = kTLVType_NotSpecified;
        TLVType peerDictContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x00001301U, guardNodeId, dataVer, peerElContainer, peerDataContainer);
        SuccessOrExit(err);
        err = writer.StartContainer(ContextTag(1), kTLVType_Structure, peerDictContainer);
        SuccessOrExit(err);
        uint32_t peerDictKey = 1U;
        for (std::set<uint64_t>::const_iterator it = activePeerIds.begin();
             it != activePeerIds.end(); ++it, ++peerDictKey)
        {
            TLVType peerEntry = kTLVType_NotSpecified;

            err = writer.StartContainer(ProfileTag(kWeaveProfile_DictionaryKey, peerDictKey),
                                        kTLVType_Structure, peerEntry);
            SuccessOrExit(err);
            err = writer.Put(ContextTag(1), *it);
            SuccessOrExit(err);
            err = writer.PutString(ContextTag(2), "nest.resource.NestDetectResource");
            SuccessOrExit(err);
            err = writer.Put(ContextTag(3), static_cast<uint16_t>(9050U));
            SuccessOrExit(err);
            err = writer.Put(ContextTag(4), static_cast<uint16_t>(8U));
            SuccessOrExit(err);
            err = writer.PutString(ContextTag(5), "1.3-2");
            SuccessOrExit(err);
            err = writer.PutBoolean(ContextTag(6), true);
            SuccessOrExit(err);
            err = writer.EndContainer(peerEntry);
            SuccessOrExit(err);
        }
        err = writer.EndContainer(peerDictContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(peerDataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(peerElContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    {
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        TLVType arrContainer = kTLVType_NotSpecified;
        TLVType offContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x00001103U, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.PutString(ContextTag(1), cfg.timezoneName.c_str());
        SuccessOrExit(err);
        err = writer.StartContainer(ContextTag(3), kTLVType_Array, arrContainer);
        SuccessOrExit(err);
        err = writer.StartContainer(AnonymousTag, kTLVType_Structure, offContainer);
        SuccessOrExit(err);
        err = writer.Put(ContextTag(1), static_cast<int64_t>(0));
        SuccessOrExit(err);
        err = writer.Put(ContextTag(2), cfg.utcOffsetMinutes);
        SuccessOrExit(err);
        err = writer.EndContainer(offContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(arrContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    {
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x00001401U, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(1), cfg.appConfigComplete);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(2), cfg.deviceReady);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    {
        // 0x235a0304 SecurityArmSettingsTrait
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x235a0304U, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.Put(ContextTag(1), cfg.exitAllowanceSec);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(2), cfg.armingRequiresAuth);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    {
        // 0x235a0302 SecurityAlarmingSettingsTrait
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x235a0302U, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.Put(ContextTag(1), cfg.prealarmAwaySec);
        SuccessOrExit(err);
        err = writer.Put(ContextTag(2), cfg.prealarmHomeSec);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    {
        // 0x235a020b AmbientMotionSettingsTrait (Tag 1 = bool enable_detection)
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x235a020bU, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(1), cfg.motionDetectionEnabled);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    }

    if (part == 0 || part == 2)
    {
        // 0x00000e0f UserNFCTokenSettingsTrait: map<key, UserNFCToken{user_id, token_device_id, public_key}>
        std::vector<NfcTokenEntry> activeTokens;
        for (size_t ti = 0; ti < cfg.nfcTokens.size(); ++ti)
        {
            const NfcTokenEntry &t = cfg.nfcTokens[ti];
            if (t.enabled && t.tokenId != 0ULL && !t.publicKey.empty())
                activeTokens.push_back(t);
        }
        if (activeTokens.empty())
        {
            err = WriteEmptyDictServiceTrait(writer, 0x00000e0fU, guardNodeId, dataVer, traitCountOut);
            SuccessOrExit(err);
        }
        else
        {
            TLVType elContainer = kTLVType_NotSpecified;
            TLVType dataContainer = kTLVType_NotSpecified;
            TLVType dictContainer = kTLVType_NotSpecified;
            err = BeginServiceDataElement(writer, 0x00000e0fU, guardNodeId, dataVer, elContainer, dataContainer);
            SuccessOrExit(err);
            err = writer.StartContainer(ContextTag(1), kTLVType_Structure, dictContainer);
            SuccessOrExit(err);
            for (size_t ti = 0; ti < activeTokens.size(); ++ti)
            {
                const NfcTokenEntry &tok = activeTokens[ti];
                TLVType entryContainer = kTLVType_NotSpecified;
                uint8_t userResBuf[10];
                LittleEndian::Put16(userResBuf, 2U); // RESOURCE_TYPE_USER = 2
                LittleEndian::Put64(userResBuf + 2, tok.userId);
                err = writer.StartContainer(ProfileTag(kWeaveProfile_DictionaryKey, static_cast<uint32_t>(tok.dictKey)),
                                            kTLVType_Structure, entryContainer);
                SuccessOrExit(err);
                err = writer.PutBytes(ContextTag(1), userResBuf, sizeof(userResBuf));
                SuccessOrExit(err);
                err = writer.Put(ContextTag(2), tok.tokenId);
                SuccessOrExit(err);
                err = writer.PutBytes(ContextTag(3), tok.publicKey.data(), static_cast<uint32_t>(tok.publicKey.size()));
                SuccessOrExit(err);
                err = writer.EndContainer(entryContainer);
                SuccessOrExit(err);
            }
            err = writer.EndContainer(dictContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(dataContainer);
            SuccessOrExit(err);
            err = writer.EndContainer(elContainer);
            SuccessOrExit(err);
            traitCountOut++;
            printf("WDM nfc tokens count=%zu (0x00000e0f)\n", activeTokens.size());
            fflush(stdout);
        }
    }

    if (part == 0 || part == 3)
    {
    {
        // 0x235a0212 SecurityIntrusionSettingsTrait
        // Tag 3 = bool ambient_motion_for_intrusion_enabled
        // Tag 4 = map<uint32, CustomIntrusionRule> custom_intrusion_rules
        //   Rule: Tag 1 = ResourceId(DEVICE=1, nodeId), Tag 2 = ExpandedSecurityState (SL1: 2,3; SL2: 5,6),
        //         Tag 3 = SecurityDecisionFactType (52=HUB_GLASS_BREAK, 8=HUB_AMBIENT_MOTION, 9=HUB_DEVICE_MOVED,
        //                                           7=REMOTE_SENSOR_AMBIENT_MOTION, 1=OPEN_DOOR, 4=OPEN_WINDOW),
        //         Tag 4 = IntrusionAction (1=NONE, 2=PREALARM)
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        TLVType rulesDict = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x235a0212U, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(3), cfg.motionDetectionEnabled);
        SuccessOrExit(err);
        err = writer.StartContainer(ContextTag(4), kTLVType_Structure, rulesDict);
        SuccessOrExit(err);

        uint32_t ruleKey = 1U;
        auto addRule = [&](uint64_t devNodeId, uint32_t secState, uint32_t factType, bool enabled) -> WEAVE_ERROR {
            TLVType ruleC = kTLVType_NotSpecified;
            WEAVE_ERROR rErr = writer.StartContainer(
                ProfileTag(kWeaveProfile_DictionaryKey, ruleKey++), kTLVType_Structure, ruleC);
            if (rErr != WEAVE_NO_ERROR) return rErr;
            rErr = writer.Put(ContextTag(1), devNodeId);
            if (rErr != WEAVE_NO_ERROR) return rErr;
            rErr = writer.Put(ContextTag(2), secState);
            if (rErr != WEAVE_NO_ERROR) return rErr;
            rErr = writer.Put(ContextTag(3), factType);
            if (rErr != WEAVE_NO_ERROR) return rErr;
            rErr = writer.Put(ContextTag(4), static_cast<uint32_t>(enabled ? 2U : 1U));
            if (rErr != WEAVE_NO_ERROR) return rErr;
            return writer.EndContainer(ruleC);
        };

        const uint32_t kSl1States[2] = { 2U, 3U };
        const uint32_t kSl2States[2] = { 5U, 6U };
        const bool homeGlass = cfg.microphoneEnabled && cfg.homeGlassBreakEnabled;
        const bool awayGlass = cfg.microphoneEnabled && cfg.awayGlassBreakEnabled;
        const bool homeGuardMotion = cfg.motionDetectionEnabled && cfg.homeMotionEnabled;
        const bool awayGuardMotion = cfg.motionDetectionEnabled && cfg.awayMotionEnabled;

        // Guard Glass Break (factType 52 = SECURITY_DECISION_FACT_TYPE_HUB_GLASS_BREAK)
        for (int i = 0; i < 2; ++i) {
            err = addRule(guardNodeId, kSl1States[i], 52U, homeGlass);
            SuccessOrExit(err);
            err = addRule(guardNodeId, kSl2States[i], 52U, awayGlass);
            SuccessOrExit(err);
        }
        // Guard Ambient Motion (8) & Device Moved (9)
        for (int i = 0; i < 2; ++i) {
            err = addRule(guardNodeId, kSl1States[i], 8U, homeGuardMotion);
            SuccessOrExit(err);
            err = addRule(guardNodeId, kSl1States[i], 9U, homeGuardMotion);
            SuccessOrExit(err);
            err = addRule(guardNodeId, kSl2States[i], 8U, awayGuardMotion);
            SuccessOrExit(err);
            err = addRule(guardNodeId, kSl2States[i], 9U, awayGuardMotion);
            SuccessOrExit(err);
        }
        // Remote Detect Motion (7) + Open/Close overrides when disabled per mode
        for (std::set<uint64_t>::const_iterator peerIt = activePeerIds.begin();
             peerIt != activePeerIds.end(); ++peerIt)
        {
            const DetectSettingsEntry dcfg = FindDetectSettings(cfg, *peerIt);
            const bool effectiveMotionEnabled =
                (dcfg.majorFixtureType == 3U) ? true : ((dcfg.majorFixtureType == 2U) ? false : dcfg.motionEnabled);
            const bool detHomeMotion = cfg.motionDetectionEnabled && effectiveMotionEnabled && cfg.homeMotionEnabled && dcfg.homeEnabled;
            const bool detAwayMotion = cfg.motionDetectionEnabled && effectiveMotionEnabled && cfg.awayMotionEnabled && dcfg.awayEnabled;
            for (int i = 0; i < 2; ++i) {
                err = addRule(*peerIt, kSl1States[i], 7U, detHomeMotion);
                SuccessOrExit(err);
                err = addRule(*peerIt, kSl2States[i], 7U, detAwayMotion);
                SuccessOrExit(err);
            }
            if (dcfg.majorFixtureType != 3U && (!dcfg.homeEnabled || !dcfg.awayEnabled)) {
                const uint32_t openFact = (dcfg.majorFixtureType == 2U) ? 4U : 1U; // 4=OPEN_WINDOW, 1=OPEN_DOOR
                for (int i = 0; i < 2; ++i) {
                    err = addRule(*peerIt, kSl1States[i], openFact, dcfg.homeEnabled);
                    SuccessOrExit(err);
                    err = addRule(*peerIt, kSl2States[i], openFact, dcfg.awayEnabled);
                    SuccessOrExit(err);
                }
            }
        }

        err = writer.EndContainer(rulesDict);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }


    }

    if (part == 0 || part == 4)
    {

    {
        // 0x235a030c (Tag 1 = bool)
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x235a030cU, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(1), cfg.bypassFeatureEnabled);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    {
        // 0x235a0802 GoogleAssistantSettingsTrait (Tag 1 = bool assistant_enabled)
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x235a0802U, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(1), false);
        SuccessOrExit(err);
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    if (cfg.whereAnnotationId >= 0)
    {
        // 0x235a2103 DeviceLocatedSettingsTrait
        TLVType elContainer = kTLVType_NotSpecified;
        TLVType dataContainer = kTLVType_NotSpecified;
        uint8_t whereRid[10];
        LittleEndian::Put16(whereRid, 7U); // RESOURCE_TYPE_ANNOTATION = 7
        LittleEndian::Put64(whereRid + 2, static_cast<uint64_t>(cfg.whereAnnotationId));
        err = BeginServiceDataElement(writer, 0x235a2103U, guardNodeId, dataVer, elContainer, dataContainer);
        SuccessOrExit(err);
        err = writer.PutBytes(ContextTag(2), whereRid, sizeof(whereRid));
        SuccessOrExit(err);
        if (!cfg.guardRoom.empty())
        {
            err = writer.PutString(ContextTag(5), cfg.guardRoom.c_str());
            SuccessOrExit(err);
        }
        if (IsSupportedWhereSpokenId(cfg.whereAnnotationId))
        {
            TLVType whereSpokenArr = kTLVType_NotSpecified;
            err = writer.StartContainer(ContextTag(6), kTLVType_Array, whereSpokenArr);
            SuccessOrExit(err);
            err = writer.PutBytes(AnonymousTag, whereRid, sizeof(whereRid));
            SuccessOrExit(err);
            err = writer.EndContainer(whereSpokenArr);
            SuccessOrExit(err);
        }
        err = writer.EndContainer(dataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(elContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    }

    if (part == 0 || part >= 4)
    {
    const size_t peerStart = (part >= 4) ? static_cast<size_t>(part - 4) * kDetectsPerSettingsPart : 0U;
    const size_t peerEnd = (part >= 4) ? (peerStart + kDetectsPerSettingsPart) : activePeerIds.size();
    size_t peerIdx = 0U;
    for (std::set<uint64_t>::const_iterator peerIt = activePeerIds.begin();
         peerIt != activePeerIds.end(); ++peerIt, ++peerIdx)
    {
        if (peerIdx < peerStart || peerIdx >= peerEnd)
            continue;
        const DetectSettingsEntry dcfg = FindDetectSettings(cfg, *peerIt);
        err = WriteDetectLocatedSettingsTrait(writer, *peerIt, dcfg, dataVer, traitCountOut);
        SuccessOrExit(err);

        // 0x235a0250 SecurityChimeSettingsTrait (per remote Detect resourceId)
        TLVType chElContainer = kTLVType_NotSpecified;
        TLVType chDataContainer = kTLVType_NotSpecified;
        err = BeginServiceDataElement(writer, 0x235a0250U, *peerIt, dataVer, chElContainer, chDataContainer);
        SuccessOrExit(err);
        err = writer.PutBoolean(ContextTag(1), dcfg.chimeSound > 0U);
        SuccessOrExit(err);
        if (dcfg.chimeSound >= 1U && dcfg.chimeSound <= 2U)
        {
            err = writer.Put(ContextTag(2), dcfg.chimeSound);
            SuccessOrExit(err);
        }
        err = writer.EndContainer(chDataContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(chElContainer);
        SuccessOrExit(err);
        traitCountOut++;
    }

    }

    err = writer.EndContainer(dataListContainer);
    SuccessOrExit(err);
    err = writer.EndContainer(rootContainer);
    SuccessOrExit(err);
    err = writer.Finalize();

exit:
    return err;
}

static WEAVE_ERROR BuildWdmSubscribeRequestForTraits(PacketBuffer *buf, uint64_t subId,
                                                   const uint32_t *traits, size_t count,
                                                   uint32_t timeoutMaxSec = 120U)
{
    TLVWriter writer;
    TLVType rootContainer = kTLVType_NotSpecified;
    TLVType pathListContainer = kTLVType_NotSpecified;

    writer.Init(buf);
    WEAVE_ERROR err = writer.StartContainer(AnonymousTag, kTLVType_Structure, rootContainer);
    SuccessOrExit(err);

    err = writer.Put(ContextTag(1), subId);
    SuccessOrExit(err);

    err = writer.Put(ContextTag(2), static_cast<uint32_t>(30U));
    SuccessOrExit(err);
    err = writer.Put(ContextTag(3), timeoutMaxSec);
    SuccessOrExit(err);

    err = writer.StartContainer(ContextTag(20), kTLVType_Array, pathListContainer);
    SuccessOrExit(err);

    for (size_t i = 0; i < count; ++i)
    {
        TLVType pathContainer = kTLVType_NotSpecified;
        TLVType instContainer = kTLVType_NotSpecified;

        err = writer.StartContainer(AnonymousTag, kTLVType_Path, pathContainer);
        SuccessOrExit(err);
        err = writer.StartContainer(ContextTag(1), kTLVType_Structure, instContainer);
        SuccessOrExit(err);
        err = writer.Put(ContextTag(2), traits[i]);
        SuccessOrExit(err);
        err = writer.EndContainer(instContainer);
        SuccessOrExit(err);
        err = writer.EndContainer(pathContainer);
        SuccessOrExit(err);
    }

    err = writer.EndContainer(pathListContainer);
    SuccessOrExit(err);
    err = writer.PutBoolean(ContextTag(4), true);
    SuccessOrExit(err);
    err = writer.EndContainer(rootContainer);
    SuccessOrExit(err);
    err = writer.Finalize();

exit:
    return err;
}

static WEAVE_ERROR BuildWdmSubscribeRequestForLiveTraits(PacketBuffer *buf, uint64_t subId)
{
    return BuildWdmSubscribeRequestForTraits(
        buf, subId, kGuardLiveTraits, sizeof(kGuardLiveTraits) / sizeof(kGuardLiveTraits[0]), 120U);
}

static uint64_t ParseSubscribeResponseSubId(PacketBuffer *payload)
{
    if (!payload || payload->DataLength() == 0)
        return 0ULL;
    TLVReader reader;
    reader.Init(payload);
    if (reader.Next() != WEAVE_NO_ERROR || reader.GetType() != kTLVType_Structure)
        return 0ULL;
    TLVType outerType;
    if (reader.EnterContainer(outerType) != WEAVE_NO_ERROR)
        return 0ULL;
    uint64_t subId = 0ULL;
    while (reader.Next() == WEAVE_NO_ERROR)
    {
        uint64_t tag = reader.GetTag();
        if (IsContextTag(tag) && TagNumFromTag(tag) == 1U)
        {
            uint64_t v = 0ULL;
            if (reader.Get(v) == WEAVE_NO_ERROR)
                subId = v;
            break;
        }
    }
    reader.ExitContainer(outerType);
    return subId;
}

static WEAVE_ERROR BuildWdmSubscribeResponse(PacketBuffer *buf, uint64_t subId, uint32_t timeoutSec)
{
    TLVWriter writer;
    TLVType rootContainer = kTLVType_NotSpecified;

    writer.Init(buf);
    WEAVE_ERROR err = writer.StartContainer(AnonymousTag, kTLVType_Structure, rootContainer);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(1), subId);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(2), timeoutSec);
    SuccessOrExit(err);
    err = writer.EndContainer(rootContainer);
    SuccessOrExit(err);
    err = writer.Finalize();

exit:
    return err;
}

static void ParseSubscribeParams(PacketBuffer *payload, uint64_t &subId, uint32_t &timeoutSec)
{
    bool hasSubId = false;
    timeoutSec = 120U;
    if (payload && payload->DataLength() > 0)
    {
        TLVReader reader;
        reader.Init(payload);
        if (reader.Next() == WEAVE_NO_ERROR && reader.GetType() == kTLVType_Structure)
        {
            TLVType outerType;
            if (reader.EnterContainer(outerType) == WEAVE_NO_ERROR)
            {
                uint32_t minSec = 0;
                uint32_t maxSec = 0;
                bool hasMin = false;
                bool hasMax = false;
                while (reader.Next() == WEAVE_NO_ERROR)
                {
                    uint64_t tag = reader.GetTag();
                    if (!IsContextTag(tag))
                        continue;
                    uint32_t tagNum = TagNumFromTag(tag);
                    if (tagNum == 1)
                    {
                        uint64_t v = 0;
                        if (reader.Get(v) == WEAVE_NO_ERROR)
                        {
                            subId = v;
                            hasSubId = true;
                        }
                    }
                    else if (tagNum == 2)
                    {
                        if (reader.Get(minSec) == WEAVE_NO_ERROR)
                            hasMin = true;
                    }
                    else if (tagNum == 3)
                    {
                        if (reader.Get(maxSec) == WEAVE_NO_ERROR)
                            hasMax = true;
                    }
                }
                reader.ExitContainer(outerType);

                if (hasMax && maxSec > 0 && timeoutSec > maxSec)
                    timeoutSec = maxSec;
                if (hasMin && timeoutSec < minSec)
                    timeoutSec = minSec;
            }
        }
    }

    if (!hasSubId)
        subId = gLiveState.nextSubId++;
}

static void HandleWdmCounterSubResponse(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *msgInfo,
                                        uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    uint16_t len = payload ? payload->DataLength() : 0;
    printf("WDM counter-sub resp profile=0x%08x msgType=0x%02x src=0x%016llx dst=0x%016llx len=%u\n",
           profileId, msgType,
           static_cast<unsigned long long>(msgInfo ? msgInfo->SourceNodeId : 0ULL),
           static_cast<unsigned long long>(msgInfo ? msgInfo->DestNodeId : 0ULL),
           len);

    if (profileId == kWeaveProfile_WDM && msgType == 0x28U)
    {
        WdmPacketRecord rec;
        rec.seq = gLiveState.nextSeq++;
        rec.tsUtc = NowUtcIso8601();
        rec.hex = PayloadToHex(payload);
        if (!rec.hex.empty())
        {
            gLiveState.initialNotifys.push_back(rec);
            gLiveState.lastNotifyUtc = rec.tsUtc;
            gLiveState.notifyCount++;
            WriteWdmLiveStateJson();
        }
        if (payload)
            PacketBuffer::Free(payload);

        if (ec)
        {
            uint64_t savedNodeId = FabricState.LocalNodeId;
            FabricState.LocalNodeId = (msgInfo && msgInfo->DestNodeId != 0ULL) ? msgInfo->DestNodeId : kWdmEndpointId;
            WEAVE_ERROR ackErr = WeaveServerBase::SendStatusReport(
                ec, kWeaveProfile_Common, Common::kStatus_Success, WEAVE_NO_ERROR,
                ec->HasPeerRequestedAck() ? ExchangeContext::kSendFlag_RequestAck : 0);
            FabricState.LocalNodeId = savedNodeId;
            printf("WDM initial notify=%zu len=%u ackErr=%d\n", gLiveState.initialNotifys.size(), len, ackErr);
            fflush(stdout);
        }
        return;
    }

    if (profileId == kWeaveProfile_WDM && msgType == 0x25U)
    {
        uint64_t respSubId = ParseSubscribeResponseSubId(payload);
        gLiveState.counterSubConfirmed = true;
        WriteWdmLiveStateJson();
        printf("WDM counter SubscribeResponse subId=0x%016llx confirmed (initial_notifys=%zu)\n",
               static_cast<unsigned long long>(respSubId), gLiveState.initialNotifys.size());
        fflush(stdout);
    }
    else if (profileId == 0U && msgType == 1U && payload && len >= 6U)
    {
        const uint8_t *p = payload->Start();
        uint32_t sProfile = LittleEndian::Get32(p);
        uint16_t sCode = LittleEndian::Get16(p + 4);
        printf("WDM counter-sub StatusReport(profile=0x%08x code=0x%04x)\n",
               sProfile, static_cast<unsigned>(sCode));
        fflush(stdout);
    }
    else
    {
        LogHexBuffer("WDM counter-sub unexpected hex=", payload);
    }

    if (payload)
        PacketBuffer::Free(payload);
    if (ec)
        ec->Close();
}

static void LaunchCounterSubscription(WeaveConnection *con)
{
    if (!gLiveState.active)
        return;

    ExchangeContext *counterEc = NULL;
    if (con != NULL)
    {
        counterEc = ExchangeMgr.NewContext(con, NULL);
    }
    else if (gLiveState.hasPeer)
    {
        counterEc = ExchangeMgr.NewContext(gLiveState.guardNodeId, gLiveState.guardAddr,
                                           gLiveState.guardPort, gLiveState.guardIntf, NULL);
    }

    if (!counterEc)
        return;

    counterEc->KeyId = gLiveState.keyId;
    counterEc->EncryptionType = gLiveState.encType;
    counterEc->OnMessageReceived = HandleWdmCounterSubResponse;

    PacketBuffer *reqBuf = PacketBuffer::New();
    if (reqBuf && BuildWdmSubscribeRequestForLiveTraits(reqBuf, gLiveState.subscriptionId) == WEAVE_NO_ERROR)
    {
        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = gLiveState.serviceEndpointId;
        uint16_t cFlags = (con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck;
        WEAVE_ERROR reqErr = counterEc->SendMessage(kWeaveProfile_WDM, 0x24U, reqBuf, cFlags);
        FabricState.LocalNodeId = savedNodeId;
        printf("WDM counter SubscribeRequest traits=%zu subId=0x%016llx err=%d\n",
               sizeof(kGuardLiveTraits) / sizeof(kGuardLiveTraits[0]),
               static_cast<unsigned long long>(gLiveState.subscriptionId), reqErr);
        fflush(stdout);
        if (reqErr != WEAVE_NO_ERROR)
            counterEc->Close();
    }
    else
    {
        if (reqBuf)
            PacketBuffer::Free(reqBuf);
        counterEc->Close();
    }
}

static void SendSubscribeResponseAndLaunchCounter(ExchangeContext *ec)
{
    PacketBuffer *respBuf = PacketBuffer::New();
    if (ec && respBuf && BuildWdmSubscribeResponse(respBuf, gPendingInboundSub.subId, gPendingInboundSub.timeoutSec) == WEAVE_NO_ERROR)
    {
        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = gPendingInboundSub.targetDst;
        uint16_t sendFlags = (ec->Con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck;
        WEAVE_ERROR respErr = ec->SendMessage(kWeaveProfile_WDM, 0x25U, respBuf, sendFlags);
        FabricState.LocalNodeId = savedNodeId;
        printf("WDM SubscribeResponse subId=0x%016llx timeout=%u err=%d\n",
               static_cast<unsigned long long>(gPendingInboundSub.subId),
               gPendingInboundSub.timeoutSec, respErr);
        fflush(stdout);
    }
    else if (respBuf)
    {
        PacketBuffer::Free(respBuf);
    }

    WeaveConnection *con = gPendingInboundSub.con;
    gPendingInboundSub.active = false;
    if (ec)
        ec->Close();
    LaunchCounterSubscription(con);
}

static void RecordSettingsAckStatus(uint32_t profileId, uint8_t msgType, PacketBuffer *payload,
                                    const GuardSettingsConfig &cfg, uint64_t dataVer, const char *phase)
{
    uint32_t sProfile = 0xffffffffU;
    uint16_t sCode = 0xffffU;
    if (profileId == 0U && msgType == 1U && payload && payload->DataLength() >= 6U)
    {
        const uint8_t *p = payload->Start();
        sProfile = LittleEndian::Get32(p);
        sCode = LittleEndian::Get16(p + 4);
    }
    gLiveState.hasSettingsPush = true;
    gLiveState.lastSettingsPushUtc = NowUtcIso8601();
    gLiveState.lastSettingsAckProfile = sProfile;
    gLiveState.lastSettingsAckCode = sCode;
    gLiveState.settingsDataVersion = dataVer;
    gLiveState.settingsPincodesConfigured = !cfg.pin.empty();
    gLiveState.settingsConfigDone = cfg.appConfigComplete && cfg.deviceReady;
    gLiveState.settingsTimezone = cfg.timezoneName;
    WriteWdmLiveStateJson();
    printf("WDM settings %s notify ACK profile=0x%08x code=0x%04x ver=%llu\n",
           phase, sProfile, static_cast<unsigned>(sCode),
           static_cast<unsigned long long>(dataVer));
    fflush(stdout);
}

static void HandleWdmInboundSubNotifyTimeout(ExchangeContext *ec);

static void HandleWdmInboundSubNotifyAck(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *,
                                         uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    char phaseBuf[24];
    snprintf(phaseBuf, sizeof(phaseBuf), "initial-p%d", gPendingInboundSub.notifyPart);
    RecordSettingsAckStatus(profileId, msgType, payload, gPendingInboundSub.pendingCfg,
                            gPendingInboundSub.pendingVer, phaseBuf);
    if (payload)
        PacketBuffer::Free(payload);
    const int totalParts = GetServiceSettingsPartCount(gPendingInboundSub.pendingCfg);
    if (gPendingInboundSub.notifyPart < totalParts && ec)
    {
        gPendingInboundSub.notifyPart++;
        const int nextPart = gPendingInboundSub.notifyPart;
        PacketBuffer *pNextBuf = PacketBuffer::New();
        size_t pNextTraits = 0;
        WEAVE_ERROR buildErr = pNextBuf
            ? BuildServiceSettingsNotification(pNextBuf, gPendingInboundSub.subId, gPendingInboundSub.guardNodeId,
                                               gPendingInboundSub.pendingCfg, gPendingInboundSub.pendingVer,
                                               pNextTraits, nextPart)
            : WEAVE_ERROR_NO_MEMORY;
        if (pNextBuf && buildErr == WEAVE_NO_ERROR)
        {
            uint16_t pNextLen = pNextBuf->DataLength();
            ec->OnMessageReceived = HandleWdmInboundSubNotifyAck;
            ec->OnResponseTimeout = HandleWdmInboundSubNotifyTimeout;
            ec->ResponseTimeout = 5000U;
            uint64_t savedNodeId = FabricState.LocalNodeId;
            FabricState.LocalNodeId = gPendingInboundSub.targetDst;
            uint16_t sendFlags = ((ec->Con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck) |
                                 ExchangeContext::kSendFlag_ExpectResponse;
            WEAVE_ERROR pNextErr = ec->SendMessage(kWeaveProfile_WDM, 0x28U, pNextBuf, sendFlags);
            FabricState.LocalNodeId = savedNodeId;
            printf("WDM settings initial-p%d notify sent traits=%zu len=%u subId=0x%016llx ver=%llu err=%d\n",
                   nextPart, pNextTraits, static_cast<unsigned>(pNextLen),
                   static_cast<unsigned long long>(gPendingInboundSub.subId),
                   static_cast<unsigned long long>(gPendingInboundSub.pendingVer), pNextErr);
            fflush(stdout);
            if (pNextErr == WEAVE_NO_ERROR)
                return;
        }
        else
        {
            printf("WDM settings initial-p%d build FAILED err=%d traits=%zu subId=0x%016llx ver=%llu\n",
                   nextPart, buildErr, pNextTraits,
                   static_cast<unsigned long long>(gPendingInboundSub.subId),
                   static_cast<unsigned long long>(gPendingInboundSub.pendingVer));
            fflush(stdout);
            if (pNextBuf)
                PacketBuffer::Free(pNextBuf);
        }
    }
    SendSubscribeResponseAndLaunchCounter(ec);
}

static void HandleWdmInboundSubNotifyTimeout(ExchangeContext *ec)
{
    printf("WDM settings initial notify timed out subId=0x%016llx\n",
           static_cast<unsigned long long>(gPendingInboundSub.subId));
    fflush(stdout);
    SendSubscribeResponseAndLaunchCounter(ec);
}

static GuardSettingsConfig gPendingPushCfg;
static uint64_t gPendingPushVer = 0;
static int gPendingPushPart = 1;

static void HandleWdmSettingsPushTimeout(ExchangeContext *ec);

static void HandleWdmSettingsPushAck(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *,
                                     uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    char phaseBuf[24];
    snprintf(phaseBuf, sizeof(phaseBuf), "update-p%d", gPendingPushPart);
    RecordSettingsAckStatus(profileId, msgType, payload, gPendingPushCfg, gPendingPushVer, phaseBuf);
    if (payload)
        PacketBuffer::Free(payload);
    if (ec)
        ec->Close();
    const int totalParts = GetServiceSettingsPartCount(gPendingPushCfg);
    if (gPendingPushPart < totalParts && gLiveState.active && gLiveState.hasPeer)
    {
        gPendingPushPart++;
        const int nextPart = gPendingPushPart;
        ExchangeContext *pNextEc = ExchangeMgr.NewContext(
            gLiveState.guardNodeId, gLiveState.guardAddr, gLiveState.guardPort, gLiveState.guardIntf, NULL);
        if (pNextEc)
        {
            pNextEc->KeyId = gLiveState.keyId;
            pNextEc->EncryptionType = gLiveState.encType;
            pNextEc->OnMessageReceived = HandleWdmSettingsPushAck;
            pNextEc->OnResponseTimeout = HandleWdmSettingsPushTimeout;
            pNextEc->ResponseTimeout = 5000U;
            PacketBuffer *pNextBuf = PacketBuffer::New();
            size_t pNextTraits = 0;
            WEAVE_ERROR buildErr = pNextBuf
                ? BuildServiceSettingsNotification(pNextBuf, gLiveState.subscriptionId,
                                                   gLiveState.guardNodeId, gPendingPushCfg, gPendingPushVer,
                                                   pNextTraits, nextPart)
                : WEAVE_ERROR_NO_MEMORY;
            if (pNextBuf && buildErr == WEAVE_NO_ERROR)
            {
                uint16_t pNextLen = pNextBuf->DataLength();
                uint64_t savedNodeId = FabricState.LocalNodeId;
                FabricState.LocalNodeId = gLiveState.serviceEndpointId;
                WEAVE_ERROR pNextErr = pNextEc->SendMessage(
                    kWeaveProfile_WDM, 0x28U, pNextBuf,
                    ExchangeContext::kSendFlag_RequestAck | ExchangeContext::kSendFlag_ExpectResponse);
                FabricState.LocalNodeId = savedNodeId;
                printf("WDM settings update-p%d notify sent traits=%zu len=%u subId=0x%016llx ver=%llu err=%d\n",
                       nextPart, pNextTraits, static_cast<unsigned>(pNextLen),
                       static_cast<unsigned long long>(gLiveState.subscriptionId),
                       static_cast<unsigned long long>(gPendingPushVer), pNextErr);
                fflush(stdout);
                if (pNextErr != WEAVE_NO_ERROR)
                    pNextEc->Close();
            }
            else
            {
                printf("WDM settings update-p%d build FAILED err=%d traits=%zu subId=0x%016llx ver=%llu\n",
                       nextPart, buildErr, pNextTraits,
                       static_cast<unsigned long long>(gLiveState.subscriptionId),
                       static_cast<unsigned long long>(gPendingPushVer));
                fflush(stdout);
                if (pNextBuf)
                    PacketBuffer::Free(pNextBuf);
                pNextEc->Close();
            }
        }
    }
}

static void HandleWdmSettingsPushTimeout(ExchangeContext *ec)
{
    printf("WDM settings update notify timed out ver=%llu\n",
           static_cast<unsigned long long>(gPendingPushVer));
    fflush(stdout);
    if (ec)
        ec->Close();
}

static std::string GetStateDir()
{
    const char *statePath = getenv("WYSE_WDM_STATE_PATH");
    if (statePath && *statePath)
    {
        std::string s(statePath);
        size_t slash = s.rfind('/');
        if (slash != std::string::npos && slash > 0)
            return s.substr(0, slash);
    }
    return std::string("/state");
}

struct PendingGuardCommand {
    bool inFlight = false;
    std::string id;
    uint32_t profileId = 0;
    uint32_t commandType = 0;
};

static PendingGuardCommand gPendingCmd;

static void WriteCommandResultJson(const std::string &cmdId, bool ok, uint32_t respProfile, uint8_t respMsgType,
                                   uint32_t statusProfile, uint16_t statusCode, const std::string &respHex,
                                   const std::string &detail)
{
    std::string outPath = GetStateDir() + "/guard-command-result.json";
    std::string tmpPath = outPath + ".tmp";
    FILE *f = fopen(tmpPath.c_str(), "w");
    if (!f)
        return;
    fprintf(f, "{\n");
    fprintf(f, "  \"id\": \"%s\",\n", cmdId.c_str());
    fprintf(f, "  \"ok\": %s,\n", ok ? "true" : "false");
    fprintf(f, "  \"resp_profile\": \"0x%08x\",\n", respProfile);
    fprintf(f, "  \"resp_msg_type\": \"0x%02x\",\n", static_cast<unsigned>(respMsgType));
    fprintf(f, "  \"status_profile\": \"0x%08x\",\n", statusProfile);
    fprintf(f, "  \"status_code\": \"0x%04x\",\n", static_cast<unsigned>(statusCode));
    fprintf(f, "  \"resp_hex\": \"%s\",\n", respHex.c_str());
    fprintf(f, "  \"detail\": \"%s\",\n", detail.c_str());
    fprintf(f, "  \"ts_utc\": \"%s\"\n", NowUtcIso8601().c_str());
    fprintf(f, "}\n");
    fclose(f);
    chmod(tmpPath.c_str(), 0644);
    rename(tmpPath.c_str(), outPath.c_str());
}

static WEAVE_ERROR BuildCustomCommandRequest(PacketBuffer *buf, uint64_t guardNodeId, uint32_t profileId,
                                             uint32_t schemaVer, uint32_t commandType,
                                             const std::vector<uint8_t> &argsTlv)
{
    TLVWriter writer;
    TLVType root = kTLVType_NotSpecified;
    TLVType pathC = kTLVType_NotSpecified;
    TLVType instC = kTLVType_NotSpecified;

    writer.Init(buf);
    WEAVE_ERROR err = writer.StartContainer(AnonymousTag, kTLVType_Structure, root);
    SuccessOrExit(err);

    err = writer.StartContainer(ContextTag(1), kTLVType_Path, pathC);
    SuccessOrExit(err);
    err = writer.StartContainer(ContextTag(1), kTLVType_Structure, instC);
    SuccessOrExit(err);
    err = writer.Put(ContextTag(1), guardNodeId);
    SuccessOrExit(err);
    if (schemaVer > 1U)
    {
        TLVType profArr = kTLVType_NotSpecified;
        err = writer.StartContainer(ContextTag(2), kTLVType_Array, profArr);
        SuccessOrExit(err);
        err = writer.Put(AnonymousTag, profileId);
        SuccessOrExit(err);
        err = writer.Put(AnonymousTag, static_cast<uint16_t>(schemaVer));
        SuccessOrExit(err);
        err = writer.EndContainer(profArr);
        SuccessOrExit(err);
    }
    else
    {
        err = writer.Put(ContextTag(2), profileId);
        SuccessOrExit(err);
    }
    err = writer.EndContainer(instC);
    SuccessOrExit(err);
    err = writer.EndContainer(pathC);
    SuccessOrExit(err);

    err = writer.Put(ContextTag(2), commandType);
    SuccessOrExit(err);

    if (argsTlv.size() >= 2U && argsTlv.front() == 0x15U && argsTlv.back() == 0x18U)
    {
        err = writer.PutPreEncodedContainer(ContextTag(20), kTLVType_Structure,
                                            argsTlv.data() + 1U, static_cast<uint32_t>(argsTlv.size() - 1U));
        SuccessOrExit(err);
    }

    err = writer.EndContainer(root);
    SuccessOrExit(err);
    err = writer.Finalize();

exit:
    return err;
}

static void HandleGuardCommandResponse(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *,
                                       uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    uint32_t sProfile = 0U;
    uint16_t sCode = 0U;
    std::string hex = PayloadToHex(payload);
    if (profileId == 0U && msgType == 1U && payload && payload->DataLength() >= 6U)
    {
        const uint8_t *rp = payload->Start();
        sProfile = LittleEndian::Get32(rp);
        sCode = LittleEndian::Get16(rp + 4);
    }
    bool ok = ((profileId == kWeaveProfile_WDM && msgType == 0x2AU) ||
               (profileId == 0U && msgType == 1U && sProfile == 0U && sCode == 0U));
    printf("WDM custom-cmd resp id=%s ok=%u profile=0x%08x msgType=0x%02x status=(0x%08x,0x%04x) hexLen=%zu\n",
           gPendingCmd.id.c_str(), ok ? 1U : 0U, profileId, static_cast<unsigned>(msgType),
           sProfile, static_cast<unsigned>(sCode), hex.size());
    fflush(stdout);
    WriteCommandResultJson(gPendingCmd.id, ok, profileId, msgType, sProfile, sCode, hex,
                           ok ? "command_accepted" : "command_rejected");
    gPendingCmd.inFlight = false;
    if (payload)
        PacketBuffer::Free(payload);
    if (ec)
        ec->Close();
}

static void HandleGuardCommandTimeout(ExchangeContext *ec)
{
    printf("WDM custom-cmd timeout id=%s\n", gPendingCmd.id.c_str());
    fflush(stdout);
    WriteCommandResultJson(gPendingCmd.id, false, 0U, 0U, 0U, 0U, "", "timeout");
    gPendingCmd.inFlight = false;
    if (ec)
        ec->Close();
}

static void CheckCommandQueueTimer(System::Layer *, void *, System::Error)
{
    if (Done)
        return;

    std::string cmdPath = GetStateDir() + "/guard-command.json";
    struct stat cmdSt;
    if (stat(cmdPath.c_str(), &cmdSt) == 0)
    {
        std::vector<uint8_t> raw;
        if (ReadBinaryFile(cmdPath, raw))
        {
            remove(cmdPath.c_str());
            std::string json(raw.begin(), raw.end());
            std::string cmdId;
            std::string profileStr;
            std::string targetNodeStr;
            std::string argsHex;
            int64_t cmdType = 1;
            int64_t schemaVer = 1;
            ExtractJsonString(json, "id", cmdId);
            ExtractJsonString(json, "profile_id", profileStr);
            ExtractJsonString(json, "target_node_id", targetNodeStr);
            ExtractJsonInt64(json, "command_type", cmdType);
            ExtractJsonInt64(json, "schema_version", schemaVer);
            ExtractJsonString(json, "args_tlv_hex", argsHex);

            uint32_t profId = static_cast<uint32_t>(strtoul(profileStr.c_str(), NULL, 0));
            uint64_t reqTargetNodeId = !targetNodeStr.empty() ? strtoull(targetNodeStr.c_str(), NULL, 16) : 0ULL;
            bool isDetectTarget = (reqTargetNodeId != 0ULL && reqTargetNodeId != gLiveState.guardNodeId);
            std::vector<uint8_t> argsBytes;
            bool argsOk = HexToBytesAny(argsHex, argsBytes);

            if (cmdId.empty() || profId == 0U || !argsOk)
            {
                WriteCommandResultJson(cmdId, false, 0U, 0U, 0U, 0U, "", "invalid_command_json");
            }
            else if (gPendingCmd.inFlight)
            {
                WriteCommandResultJson(cmdId, false, 0U, 0U, 0U, 0U, "", "command_in_flight");
            }
            else if (!isDetectTarget && (!gLiveState.active || !gLiveState.counterSubConfirmed || !gLiveState.hasPeer))
            {
                WriteCommandResultJson(cmdId, false, 0U, 0U, 0U, 0U, "", "guard_not_connected");
            }
            else
            {
                uint64_t destNodeId = gLiveState.guardNodeId;
                IPAddress destAddr = gLiveState.guardAddr;
                uint16_t destPort = gLiveState.guardPort;
                InterfaceId destIntf = gLiveState.guardIntf;
                uint16_t destKeyId = gLiveState.keyId;
                uint8_t destEncType = gLiveState.encType;
                uint64_t srcEndpointId = gLiveState.serviceEndpointId;
                uint32_t respTimeoutMs = 8000U;
                bool peerReady = true;

                if (isDetectTarget)
                {
                    std::map<uint64_t, DetectWdmState>::const_iterator dit = gDetects.find(reqTargetNodeId);
                    if (dit == gDetects.end() || !dit->second.hasPeer || dit->second.keyId == 0U)
                    {
                        peerReady = false;
                    }
                    else
                    {
                        destNodeId = dit->second.nodeId;
                        destAddr = dit->second.peerAddr;
                        destPort = dit->second.peerPort;
                        destIntf = dit->second.peerIntf;
                        destKeyId = dit->second.keyId;
                        destEncType = dit->second.encType;
                        srcEndpointId = dit->second.serviceEndpointId;
                        respTimeoutMs = 10000U;
                    }
                }

                if (!peerReady)
                {
                    WriteCommandResultJson(cmdId, false, 0U, 0U, 0U, 0U, "", "detect_not_connected");
                }
                else
                {
                    ExchangeContext *cmdEc = ExchangeMgr.NewContext(destNodeId, destAddr, destPort, destIntf, NULL);
                    PacketBuffer *cmdBuf = PacketBuffer::New();
                    WEAVE_ERROR buildErr = WEAVE_ERROR_NO_MEMORY;
                    if (cmdEc && cmdBuf)
                    {
                        buildErr = BuildCustomCommandRequest(cmdBuf, destNodeId, profId,
                                                             static_cast<uint32_t>(schemaVer),
                                                             static_cast<uint32_t>(cmdType), argsBytes);
                    }
                    if (cmdEc && cmdBuf && buildErr == WEAVE_NO_ERROR)
                    {
                        cmdEc->KeyId = destKeyId;
                        cmdEc->EncryptionType = destEncType;
                        cmdEc->OnMessageReceived = HandleGuardCommandResponse;
                        cmdEc->OnResponseTimeout = HandleGuardCommandTimeout;
                        cmdEc->ResponseTimeout = respTimeoutMs;
                        gPendingCmd.inFlight = true;
                        gPendingCmd.id = cmdId;
                        gPendingCmd.profileId = profId;
                        gPendingCmd.commandType = static_cast<uint32_t>(cmdType);

                        uint64_t savedNodeId = FabricState.LocalNodeId;
                        FabricState.LocalNodeId = srcEndpointId;
                        WEAVE_ERROR cmdErr = cmdEc->SendMessage(
                            kWeaveProfile_WDM, 0x29U, cmdBuf,
                            ExchangeContext::kSendFlag_RequestAck | ExchangeContext::kSendFlag_ExpectResponse);
                        FabricState.LocalNodeId = savedNodeId;
                        printf("WDM custom-cmd sent id=%s dst=0x%016llx profile=0x%08x ver=%lld cmd=%lld err=%d\n",
                               cmdId.c_str(), static_cast<unsigned long long>(destNodeId), profId,
                               static_cast<long long>(schemaVer), static_cast<long long>(cmdType), cmdErr);
                        fflush(stdout);
                        if (cmdErr != WEAVE_NO_ERROR)
                        {
                            gPendingCmd.inFlight = false;
                            WriteCommandResultJson(cmdId, false, 0U, 0U, 0U, 0U, "", "send_failed");
                            cmdEc->Close();
                        }
                    }
                    else
                    {
                        if (cmdBuf)
                            PacketBuffer::Free(cmdBuf);
                        if (cmdEc)
                            cmdEc->Close();
                        WriteCommandResultJson(cmdId, false, 0U, 0U, 0U, 0U, "", "build_failed");
                    }
                }
            }
        }
    }

    SystemLayer.StartTimer(250U, CheckCommandQueueTimer, NULL);
}

static void HandleDetectSettingsPushAck(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *,
                                        uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    uint64_t nodeId = ec ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ec->AppState)) : 0ULL;
    uint32_t sProfile = 0xffffffffU;
    uint16_t sCode = 0xffffU;
    if (profileId == 0U && msgType == 1U && payload && payload->DataLength() >= 6U)
    {
        const uint8_t *p = payload->Start();
        sProfile = LittleEndian::Get32(p);
        sCode = LittleEndian::Get16(p + 4);
    }
    std::map<uint64_t, DetectWdmState>::iterator detIt = gDetects.find(nodeId);
    if (detIt != gDetects.end())
    {
        detIt->second.lastSettingsAckProfile = sProfile;
        detIt->second.lastSettingsAckCode = sCode;
        if (sProfile == 0U && sCode == 0U)
            detIt->second.pendingSettingsPush = false;
        WriteDetectsWdmStateJson();
    }
    printf("WDM detect update notify ACK node=0x%016llx profile=0x%08x code=0x%04x\n",
           static_cast<unsigned long long>(nodeId), sProfile, static_cast<unsigned>(sCode));
    fflush(stdout);
    if (payload)
        PacketBuffer::Free(payload);
    if (ec)
        ec->Close();
}

static void HandleDetectSettingsPushTimeout(ExchangeContext *ec)
{
    uint64_t nodeId = ec ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ec->AppState)) : 0ULL;
    std::map<uint64_t, DetectWdmState>::iterator detIt = gDetects.find(nodeId);
    if (detIt != gDetects.end())
        detIt->second.pendingSettingsPush = true;
    printf("WDM detect update notify timed out node=0x%016llx (will retry on wakeup)\n",
           static_cast<unsigned long long>(nodeId));
    fflush(stdout);
    if (ec)
        ec->Close();
}

static void PushSettingsToDetect(DetectWdmState &d, const GuardSettingsConfig &cfg, uint64_t pushVer)
{
    if (!d.counterSubConfirmed || !d.hasPeer || d.subscriptionId == 0ULL)
    {
        d.pendingSettingsPush = true;
        return;
    }
    ExchangeContext *dPushEc = ExchangeMgr.NewContext(
        d.nodeId, d.peerAddr, d.peerPort, d.peerIntf, reinterpret_cast<void *>(static_cast<uintptr_t>(d.nodeId)));
    if (!dPushEc)
    {
        d.pendingSettingsPush = true;
        return;
    }
    dPushEc->KeyId = d.keyId;
    dPushEc->EncryptionType = d.encType;
    dPushEc->OnMessageReceived = HandleDetectSettingsPushAck;
    dPushEc->OnResponseTimeout = HandleDetectSettingsPushTimeout;
    dPushEc->ResponseTimeout = 15000U;

    PacketBuffer *dPushBuf = PacketBuffer::New();
    size_t dTraitCount = 0;
    if (dPushBuf &&
        BuildDetectSettingsNotification(dPushBuf, d.subscriptionId, d.nodeId, cfg, pushVer, dTraitCount, 3) == WEAVE_NO_ERROR)
    {
        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = d.serviceEndpointId;
        WEAVE_ERROR dPushErr = dPushEc->SendMessage(
            kWeaveProfile_WDM, 0x28U, dPushBuf,
            ExchangeContext::kSendFlag_RequestAck | ExchangeContext::kSendFlag_ExpectResponse);
        FabricState.LocalNodeId = savedNodeId;
        printf("WDM detect update notify sent traits=%zu node=0x%016llx subId=0x%016llx ver=%llu err=%d\n",
               dTraitCount, static_cast<unsigned long long>(d.nodeId),
               static_cast<unsigned long long>(d.subscriptionId),
               static_cast<unsigned long long>(pushVer), dPushErr);
        fflush(stdout);
        if (dPushErr != WEAVE_NO_ERROR)
        {
            d.pendingSettingsPush = true;
            dPushEc->Close();
        }
        else
        {
            d.pendingSettingsPush = false;
        }
    }
    else
    {
        if (dPushBuf)
            PacketBuffer::Free(dPushBuf);
        d.pendingSettingsPush = true;
        dPushEc->Close();
    }
}

static void CheckSettingsReloadTimer(System::Layer *, void *, System::Error)
{
    if (Done)
        return;

    bool guardReady = (gLiveState.active && gLiveState.counterSubConfirmed && gLiveState.hasPeer && !gPendingInboundSub.active);
    bool anyDetectReady = false;
    for (std::map<uint64_t, DetectWdmState>::const_iterator itCheck = gDetects.begin(); itCheck != gDetects.end(); ++itCheck)
    {
        if (itCheck->second.counterSubConfirmed && itCheck->second.hasPeer && itCheck->second.subscriptionId != 0ULL)
        {
            anyDetectReady = true;
            break;
        }
    }

    if (guardReady || anyDetectReady)
    {
        std::string path = GetGuardSettingsPath();
        struct stat st;
        if (stat(path.c_str(), &st) == 0 && StampFromStat(st) != gLastSettingsStamp)
        {
            GuardSettingsConfig cfg;
            SettingsFileStamp stamp;
            if (LoadGuardSettings(path, cfg, &stamp) && cfg.valid)
            {
                gLastSettingsStamp = stamp;
                SyncDynamicDetectsFromConfig(cfg);
                uint64_t pushVer = ++gSettingsDataVersion;
                if (cfg.version > pushVer)
                {
                    pushVer = cfg.version;
                    gSettingsDataVersion = pushVer;
                }
                if (guardReady)
                {
                    ExchangeContext *pushEc = ExchangeMgr.NewContext(
                        gLiveState.guardNodeId, gLiveState.guardAddr, gLiveState.guardPort, gLiveState.guardIntf, NULL);
                    if (pushEc)
                    {
                        pushEc->KeyId = gLiveState.keyId;
                        pushEc->EncryptionType = gLiveState.encType;
                        pushEc->OnMessageReceived = HandleWdmSettingsPushAck;
                        pushEc->OnResponseTimeout = HandleWdmSettingsPushTimeout;
                        pushEc->ResponseTimeout = 5000U;

                        PacketBuffer *pushBuf = PacketBuffer::New();
                        size_t traitCount = 0;
                        WEAVE_ERROR buildErr = pushBuf
                            ? BuildServiceSettingsNotification(pushBuf, gLiveState.subscriptionId,
                                                               gLiveState.guardNodeId, cfg, pushVer, traitCount, 1)
                            : WEAVE_ERROR_NO_MEMORY;
                        if (pushBuf && buildErr == WEAVE_NO_ERROR)
                        {
                            uint16_t pushLen = pushBuf->DataLength();
                            gPendingPushCfg = cfg;
                            gPendingPushVer = pushVer;
                            gPendingPushPart = 1;
                            uint64_t savedNodeId = FabricState.LocalNodeId;
                            FabricState.LocalNodeId = gLiveState.serviceEndpointId;
                            WEAVE_ERROR pushErr = pushEc->SendMessage(
                                kWeaveProfile_WDM, 0x28U, pushBuf,
                                ExchangeContext::kSendFlag_RequestAck | ExchangeContext::kSendFlag_ExpectResponse);
                            FabricState.LocalNodeId = savedNodeId;
                            printf("WDM settings update-p1 notify sent traits=%zu len=%u subId=0x%016llx ver=%llu err=%d\n",
                                   traitCount, static_cast<unsigned>(pushLen),
                                   static_cast<unsigned long long>(gLiveState.subscriptionId),
                                   static_cast<unsigned long long>(pushVer), pushErr);
                            fflush(stdout);
                            if (pushErr != WEAVE_NO_ERROR)
                                pushEc->Close();
                        }
                        else
                        {
                            printf("WDM settings update-p1 build FAILED err=%d traits=%zu subId=0x%016llx ver=%llu\n",
                                   buildErr, traitCount,
                                   static_cast<unsigned long long>(gLiveState.subscriptionId),
                                   static_cast<unsigned long long>(pushVer));
                            fflush(stdout);
                            if (pushBuf)
                                PacketBuffer::Free(pushBuf);
                            pushEc->Close();
                        }
                    }
                }
                for (std::map<uint64_t, DetectWdmState>::iterator detIt = gDetects.begin(); detIt != gDetects.end(); ++detIt)
                {
                    PushSettingsToDetect(detIt->second, cfg, pushVer);
                }
            }
        }
    }

    SystemLayer.StartTimer(1000U, CheckSettingsReloadTimer, NULL);
}

static void HandleDetectCounterSubResponse(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *msgInfo,
                                             uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    uint16_t len = payload ? payload->DataLength() : 0;
    uint64_t srcNodeId = (msgInfo && msgInfo->SourceNodeId != 0ULL) ? msgInfo->SourceNodeId : gPendingDetectSub.nodeId;
    DetectWdmState &d = gDetects[srcNodeId];
    printf("WDM detect counter-sub resp profile=0x%08x msgType=0x%02x src=0x%016llx len=%u\n",
           profileId, msgType, static_cast<unsigned long long>(srcNodeId), len);

    if (profileId == kWeaveProfile_WDM && msgType == 0x28U)
    {
        WdmPacketRecord rec;
        rec.seq = d.nextSeq++;
        rec.tsUtc = NowUtcIso8601();
        rec.hex = PayloadToHex(payload);
        if (!rec.hex.empty())
        {
            d.initialNotifys.push_back(rec);
            d.lastNotifyUtc = rec.tsUtc;
            d.notifyCount++;
            WriteDetectsWdmStateJson();
        }
        if (payload)
            PacketBuffer::Free(payload);
        if (ec)
        {
            uint64_t savedNodeId = FabricState.LocalNodeId;
            FabricState.LocalNodeId = (msgInfo && msgInfo->DestNodeId != 0ULL) ? msgInfo->DestNodeId : d.serviceEndpointId;
            WEAVE_ERROR ackErr = WeaveServerBase::SendStatusReport(
                ec, kWeaveProfile_Common, Common::kStatus_Success, WEAVE_NO_ERROR,
                ec->HasPeerRequestedAck() ? ExchangeContext::kSendFlag_RequestAck : 0);
            FabricState.LocalNodeId = savedNodeId;
            printf("WDM detect initial-sub notify=%zu len=%u ackErr=%d\n", d.initialNotifys.size(), len, ackErr);
            fflush(stdout);
        }
        return;
    }

    if (profileId == kWeaveProfile_WDM && msgType == 0x25U)
    {
        uint64_t respSubId = ParseSubscribeResponseSubId(payload);
        d.counterSubConfirmed = true;
        WriteDetectsWdmStateJson();
        printf("WDM detect counter SubscribeResponse src=0x%016llx subId=0x%016llx confirmed (initial_notifys=%zu)\n",
               static_cast<unsigned long long>(srcNodeId),
               static_cast<unsigned long long>(respSubId),
               d.initialNotifys.size());
        fflush(stdout);
    }
    else if (profileId == 0U && msgType == 1U && payload && len >= 6U)
    {
        const uint8_t *p = payload->Start();
        uint32_t sProfile = LittleEndian::Get32(p);
        uint16_t sCode = LittleEndian::Get16(p + 4);
        printf("WDM detect counter-sub StatusReport(src=0x%016llx profile=0x%08x code=0x%04x)\n",
               static_cast<unsigned long long>(srcNodeId), sProfile, static_cast<unsigned>(sCode));
        fflush(stdout);
    }

    if (payload)
        PacketBuffer::Free(payload);
    if (ec)
        ec->Close();
}

static void LaunchDetectCounterSubscription(uint64_t detectNodeId, WeaveConnection *con)
{
    std::map<uint64_t, DetectWdmState>::iterator it = gDetects.find(detectNodeId);
    if (it == gDetects.end())
        return;
    DetectWdmState &d = it->second;

    ExchangeContext *counterEc = NULL;
    if (con != NULL)
        counterEc = ExchangeMgr.NewContext(con, NULL);
    else if (d.hasPeer)
        counterEc = ExchangeMgr.NewContext(d.nodeId, d.peerAddr, d.peerPort, d.peerIntf, NULL);

    if (!counterEc)
        return;

    counterEc->KeyId = d.keyId;
    counterEc->EncryptionType = d.encType;
    counterEc->OnMessageReceived = HandleDetectCounterSubResponse;

    uint64_t cSubId = d.subscriptionId;
    PacketBuffer *reqBuf = PacketBuffer::New();
    if (reqBuf &&
        BuildWdmSubscribeRequestForTraits(
            reqBuf, cSubId, kDetectLiveTraits, sizeof(kDetectLiveTraits) / sizeof(kDetectLiveTraits[0]), 1200U) == WEAVE_NO_ERROR)
    {
        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = d.serviceEndpointId;
        uint16_t cFlags = (con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck;
        WEAVE_ERROR reqErr = counterEc->SendMessage(kWeaveProfile_WDM, 0x24U, reqBuf, cFlags);
        FabricState.LocalNodeId = savedNodeId;
        printf("WDM detect counter SubscribeRequest src=0x%016llx traits=%zu subId=0x%016llx err=%d\n",
               static_cast<unsigned long long>(d.nodeId),
               sizeof(kDetectLiveTraits) / sizeof(kDetectLiveTraits[0]),
               static_cast<unsigned long long>(cSubId), reqErr);
        fflush(stdout);
        if (reqErr != WEAVE_NO_ERROR)
            counterEc->Close();
    }
    else
    {
        if (reqBuf)
            PacketBuffer::Free(reqBuf);
        counterEc->Close();
    }
}

static void SendDetectInitNotifyStep(ExchangeContext *ec);

static void SendDetectSubscribeResponse(ExchangeContext *ec)
{
    if (gPendingDetectSub.ec == ec)
        gPendingDetectSub.ec = NULL;
    WeaveConnection *con = ec ? ec->Con : NULL;
    PacketBuffer *respBuf = PacketBuffer::New();
    if (ec && respBuf && BuildWdmSubscribeResponse(respBuf, gPendingDetectSub.subId, gPendingDetectSub.timeoutSec) == WEAVE_NO_ERROR)
    {
        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = gPendingDetectSub.targetDst;
        uint16_t sendFlags = (con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck;
        WEAVE_ERROR respErr = ec->SendMessage(kWeaveProfile_WDM, 0x25U, respBuf, sendFlags);
        FabricState.LocalNodeId = savedNodeId;
        printf("WDM detect SubscribeResponse src=0x%016llx subId=0x%016llx timeout=%u err=%d\n",
               static_cast<unsigned long long>(gPendingDetectSub.nodeId),
               static_cast<unsigned long long>(gPendingDetectSub.subId),
               gPendingDetectSub.timeoutSec, respErr);
        fflush(stdout);
    }
    else if (respBuf)
    {
        PacketBuffer::Free(respBuf);
    }
    if (ec)
        ec->Close();
    LaunchDetectCounterSubscription(gPendingDetectSub.nodeId, con);
}

static void HandleDetectInitNotifyAck(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *,
                                      uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    if (ec != gPendingDetectSub.ec)
    {
        if (payload)
            PacketBuffer::Free(payload);
        if (ec)
            ec->Close();
        return;
    }
    uint32_t sProfile = 0xffffffffU;
    uint16_t sCode = 0xffffU;
    if (profileId == 0U && msgType == 1U && payload && payload->DataLength() >= 6U)
    {
        const uint8_t *p = payload->Start();
        sProfile = LittleEndian::Get32(p);
        sCode = LittleEndian::Get16(p + 4);
    }
    DetectWdmState &d = gDetects[gPendingDetectSub.nodeId];
    d.lastSettingsAckProfile = sProfile;
    d.lastSettingsAckCode = sCode;
    WriteDetectsWdmStateJson();
    printf("WDM detect initial notify ACK step=%d node=0x%016llx profile=0x%08x code=0x%04x\n",
           gPendingDetectSub.step,
           static_cast<unsigned long long>(gPendingDetectSub.nodeId), sProfile, static_cast<unsigned>(sCode));
    fflush(stdout);
    if (payload)
        PacketBuffer::Free(payload);
    if (sProfile == 0U && sCode == 0U && gPendingDetectSub.step < 1)
    {
        gPendingDetectSub.step++;
        SendDetectInitNotifyStep(ec);
        return;
    }
    SendDetectSubscribeResponse(ec);
}

static void HandleDetectInitNotifyTimeout(ExchangeContext *ec)
{
    if (ec != gPendingDetectSub.ec)
    {
        if (ec)
            ec->Close();
        return;
    }
    printf("WDM detect initial notify timed out step=%d node=0x%016llx\n",
           gPendingDetectSub.step,
           static_cast<unsigned long long>(gPendingDetectSub.nodeId));
    fflush(stdout);
    SendDetectSubscribeResponse(ec);
}

static void SendDetectInitNotifyStep(ExchangeContext *ec)
{
    if (!ec)
    {
        SendDetectSubscribeResponse(ec);
        return;
    }
    PacketBuffer *notifBuf = PacketBuffer::New();
    size_t traitCount = 0;
    if (notifBuf &&
        BuildDetectSettingsNotification(notifBuf, gPendingDetectSub.subId, gPendingDetectSub.nodeId,
                                        gPendingDetectSub.cfg, gPendingDetectSub.dataVer, traitCount,
                                        gPendingDetectSub.step) == WEAVE_NO_ERROR)
    {
        ec->OnMessageReceived = HandleDetectInitNotifyAck;
        ec->OnResponseTimeout = HandleDetectInitNotifyTimeout;
        ec->ResponseTimeout = 8000U;
        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = gPendingDetectSub.targetDst;
        uint16_t sendFlags = ((ec->Con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck) |
                             ExchangeContext::kSendFlag_ExpectResponse;
        WEAVE_ERROR notifErr = ec->SendMessage(kWeaveProfile_WDM, 0x28U, notifBuf, sendFlags);
        FabricState.LocalNodeId = savedNodeId;
        printf("WDM detect initial notify sent step=%d traits=%zu node=0x%016llx ver=%llu err=%d\n",
               gPendingDetectSub.step, traitCount,
               static_cast<unsigned long long>(gPendingDetectSub.nodeId),
               static_cast<unsigned long long>(gPendingDetectSub.dataVer), notifErr);
        fflush(stdout);
        if (notifErr == WEAVE_NO_ERROR)
            return;
    }
    else if (notifBuf)
    {
        PacketBuffer::Free(notifBuf);
    }
    SendDetectSubscribeResponse(ec);
}

static void HandleDetectWdmMessage(ExchangeContext *ec, const IPPacketInfo *pktInfo, const WeaveMessageInfo *msgInfo,
                                   uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    (void) profileId;
    uint64_t srcNodeId = msgInfo->SourceNodeId;
    uint64_t targetDst = (msgInfo->DestNodeId != 0ULL) ? msgInfo->DestNodeId : kWdmEndpointId;
    DetectWdmState &d = gDetects[srcNodeId];
    d.nodeId = srcNodeId;
    d.serviceEndpointId = targetDst;
    d.keyId = msgInfo->KeyId;
    d.encType = msgInfo->EncryptionType;
    if (pktInfo)
    {
        d.hasPeer = true;
        d.peerAddr = pktInfo->SrcAddress;
        d.peerPort = pktInfo->SrcPort;
        d.peerIntf = pktInfo->Interface;
    }

    if (msgType == 0x24U)
    {
        d.subscribeReqHex = PayloadToHex(payload);
        uint64_t subId = 0ULL;
        uint32_t timeoutSec = 120U;
        ParseSubscribeParams(payload, subId, timeoutSec);
        if (payload)
        {
            PacketBuffer::Free(payload);
            payload = NULL;
        }
        d.subscriptionId = subId;
        d.timeoutSec = timeoutSec;
        d.subscribedAtUtc = NowUtcIso8601();
        d.counterSubConfirmed = false;
        d.initialNotifys.clear();
        d.latestTraitPackets.clear();
        WriteDetectsWdmStateJson();

        printf("WDM detect SubscribeRequest src=0x%016llx subId=0x%016llx timeout=%u hexLen=%zu\n",
               static_cast<unsigned long long>(srcNodeId),
               static_cast<unsigned long long>(subId),
               timeoutSec, d.subscribeReqHex.size());
        fflush(stdout);

        if (gPendingDetectSub.ec && gPendingDetectSub.ec != ec)
        {
            gPendingDetectSub.ec->Close();
            gPendingDetectSub.ec = NULL;
        }
        gPendingDetectSub.nodeId = srcNodeId;
        gPendingDetectSub.subId = subId;
        gPendingDetectSub.timeoutSec = timeoutSec;
        gPendingDetectSub.targetDst = targetDst;
        gPendingDetectSub.step = 0;
        gPendingDetectSub.ec = ec;

        GuardSettingsConfig cfg;
        if (LoadGuardSettings(GetGuardSettingsPath(), cfg) && cfg.valid && ec)
        {
            d.pendingSettingsPush = false;
            uint64_t initVer = ++gSettingsDataVersion;
            if (cfg.version > initVer)
            {
                initVer = cfg.version;
                gSettingsDataVersion = initVer;
            }
            gPendingDetectSub.cfg = cfg;
            gPendingDetectSub.dataVer = initVer;
            SendDetectInitNotifyStep(ec);
            return;
        }
        SendDetectSubscribeResponse(ec);
        return;
    }

    if (msgType == 0x28U)
    {
        WdmPacketRecord rec;
        rec.seq = d.nextSeq++;
        rec.tsUtc = NowUtcIso8601();
        rec.hex = PayloadToHex(payload);
        if (!rec.hex.empty())
        {
            std::vector<std::string> traitKeys;
            ExtractWdmDataTraitKeys(payload, traitKeys);
            for (size_t k = 0; k < traitKeys.size(); ++k)
                d.latestTraitPackets[traitKeys[k]] = rec;
            while (d.recentDeltas.size() >= 64)
                d.recentDeltas.pop_front();
            d.recentDeltas.push_back(rec);
            d.lastNotifyUtc = rec.tsUtc;
            d.notifyCount++;
            WriteDetectsWdmStateJson();
        }
    }
    else if (msgType == 0x27U)
    {
        d.lastKeepaliveUtc = NowUtcIso8601();
        d.keepaliveCount++;
        WriteDetectsWdmStateJson();
    }

    if (payload)
    {
        PacketBuffer::Free(payload);
        payload = NULL;
    }
    uint64_t savedNodeId = FabricState.LocalNodeId;
    FabricState.LocalNodeId = targetDst;
    uint16_t statusCode = (msgType == 0x28U || msgType == 0x27U) ? Common::kStatus_Success : Common::kStatus_UnsupportedMessage;
    WeaveServerBase::SendStatusReport(
        ec, kWeaveProfile_Common, statusCode, WEAVE_NO_ERROR,
        (ec && ec->HasPeerRequestedAck()) ? ExchangeContext::kSendFlag_RequestAck : 0);
    FabricState.LocalNodeId = savedNodeId;
    if (ec)
        ec->Close();

    if ((msgType == 0x28U || msgType == 0x27U) && d.pendingSettingsPush &&
        d.counterSubConfirmed && d.hasPeer && d.subscriptionId != 0ULL)
    {
        GuardSettingsConfig retryCfg;
        if (LoadGuardSettings(GetGuardSettingsPath(), retryCfg) && retryCfg.valid)
        {
            uint64_t retryVer = ++gSettingsDataVersion;
            if (retryCfg.version > retryVer)
            {
                retryVer = retryCfg.version;
                gSettingsDataVersion = retryVer;
            }
            PushSettingsToDetect(d, retryCfg, retryVer);
        }
    }
}

static void HandleWdmMessage(ExchangeContext *ec, const IPPacketInfo *pktInfo, const WeaveMessageInfo *msgInfo,
                             uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    uint16_t len = payload ? payload->DataLength() : 0;
    printf("WDM rx profile=0x%08x msgType=0x%02x src=0x%016llx dst=0x%016llx"
           " auth=%u keyId=0x%04x enc=%u con=%u len=%u\n",
           profileId, msgType,
           static_cast<unsigned long long>(msgInfo ? msgInfo->SourceNodeId : 0ULL),
           static_cast<unsigned long long>(msgInfo ? msgInfo->DestNodeId : 0ULL),
           msgInfo ? static_cast<unsigned>(msgInfo->PeerAuthMode) : 0U,
           msgInfo ? static_cast<unsigned>(msgInfo->KeyId) : 0U,
           msgInfo ? static_cast<unsigned>(msgInfo->EncryptionType) : 0U,
           (ec && ec->Con != NULL) ? 1U : 0U,
           len);
    fflush(stdout);

    if (msgInfo && msgInfo->SourceNodeId != 0ULL && msgInfo->SourceNodeId != gConfig.allowedGuardId)
    {
        HandleDetectWdmMessage(ec, pktInfo, msgInfo, profileId, msgType, payload);
        return;
    }

    uint64_t targetDst = (msgInfo && msgInfo->DestNodeId != 0ULL) ? msgInfo->DestNodeId : kWdmEndpointId;

    if (msgType == 0x24U)
    {
        std::string subReqHex = PayloadToHex(payload);
        uint64_t subId = 0ULL;
        uint32_t timeoutSec = 120U;
        ParseSubscribeParams(payload, subId, timeoutSec);
        if (payload)
        {
            PacketBuffer::Free(payload);
            payload = NULL;
        }
        printf("WDM guard SubscribeRequest src=0x%016llx subId=0x%016llx timeout=%u hexLen=%zu\n",
               static_cast<unsigned long long>(msgInfo ? msgInfo->SourceNodeId : gConfig.allowedGuardId),
               static_cast<unsigned long long>(subId), timeoutSec, subReqHex.size());
        fflush(stdout);

        std::string now = NowUtcIso8601();
        gLiveState.active = true;
        gLiveState.guardNodeId = msgInfo ? msgInfo->SourceNodeId : gConfig.allowedGuardId;
        gLiveState.serviceEndpointId = targetDst;
        gLiveState.subscriptionId = subId;
        gLiveState.keyId = msgInfo ? msgInfo->KeyId : 0U;
        gLiveState.encType = msgInfo ? msgInfo->EncryptionType : kWeaveEncryptionType_None;
        if (pktInfo)
        {
            gLiveState.hasPeer = true;
            gLiveState.guardAddr = pktInfo->SrcAddress;
            gLiveState.guardPort = pktInfo->SrcPort;
            gLiveState.guardIntf = pktInfo->Interface;
        }
        gLiveState.timeoutSec = timeoutSec;
        gLiveState.subscribedAtUtc = now;
        gLiveState.subscribeReqHex = subReqHex;
        gLiveState.lastNotifyUtc.clear();
        gLiveState.lastKeepaliveUtc.clear();
        gLiveState.notifyCount = 0;
        gLiveState.keepaliveCount = 0;
        gLiveState.counterSubConfirmed = false;
        gLiveState.nextSeq = 1;
        gLiveState.initialNotifys.clear();
        gLiveState.latestTraitPackets.clear();
        gLiveState.recentDeltas.clear();
        WriteWdmLiveStateJson();

        gPendingInboundSub.active = true;
        gPendingInboundSub.subId = subId;
        gPendingInboundSub.timeoutSec = timeoutSec;
        gPendingInboundSub.targetDst = targetDst;
        gPendingInboundSub.guardNodeId = gLiveState.guardNodeId;
        gPendingInboundSub.con = ec ? ec->Con : NULL;

        GuardSettingsConfig cfg;
        SettingsFileStamp cfgStamp;
        bool hasCfg = LoadGuardSettings(GetGuardSettingsPath(), cfg, &cfgStamp);
        if (hasCfg && cfg.valid && ec)
        {
            gLastSettingsStamp = cfgStamp;
            SyncDynamicDetectsFromConfig(cfg);
            uint64_t initVer = (cfg.version > gSettingsDataVersion) ? cfg.version : ++gSettingsDataVersion;
            gSettingsDataVersion = initVer;
            gPendingInboundSub.pendingCfg = cfg;
            gPendingInboundSub.pendingVer = initVer;
            gPendingInboundSub.notifyPart = 1;

            PacketBuffer *notifBuf = PacketBuffer::New();
            size_t traitCount = 0;
            WEAVE_ERROR buildErr = notifBuf
                ? BuildServiceSettingsNotification(notifBuf, subId, gLiveState.guardNodeId, cfg, initVer, traitCount, 1)
                : WEAVE_ERROR_NO_MEMORY;
            if (notifBuf && buildErr == WEAVE_NO_ERROR)
            {
                uint16_t notifLen = notifBuf->DataLength();
                ec->OnMessageReceived = HandleWdmInboundSubNotifyAck;
                ec->OnResponseTimeout = HandleWdmInboundSubNotifyTimeout;
                ec->ResponseTimeout = 5000U;
                uint64_t savedNodeId = FabricState.LocalNodeId;
                FabricState.LocalNodeId = targetDst;
                uint16_t sendFlags = ((ec->Con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck) |
                                     ExchangeContext::kSendFlag_ExpectResponse;
                WEAVE_ERROR notifErr = ec->SendMessage(kWeaveProfile_WDM, 0x28U, notifBuf, sendFlags);
                FabricState.LocalNodeId = savedNodeId;
                printf("WDM settings initial-p1 notify sent traits=%zu len=%u subId=0x%016llx ver=%llu err=%d\n",
                       traitCount, static_cast<unsigned>(notifLen),
                       static_cast<unsigned long long>(subId),
                       static_cast<unsigned long long>(initVer), notifErr);
                fflush(stdout);
                if (notifErr == WEAVE_NO_ERROR)
                    return;
            }
            else
            {
                printf("WDM settings initial-p1 build FAILED err=%d traits=%zu subId=0x%016llx ver=%llu\n",
                       buildErr, traitCount,
                       static_cast<unsigned long long>(subId),
                       static_cast<unsigned long long>(initVer));
                fflush(stdout);
                if (notifBuf)
                    PacketBuffer::Free(notifBuf);
            }
        }

        SendSubscribeResponseAndLaunchCounter(ec);
        return;
    }

    if (msgType == 0x28U)
    {
        WdmPacketRecord rec;
        rec.seq = gLiveState.nextSeq++;
        rec.tsUtc = NowUtcIso8601();
        rec.hex = PayloadToHex(payload);
        if (!rec.hex.empty())
        {
            std::vector<std::string> traitKeys;
            ExtractWdmDataTraitKeys(payload, traitKeys);
            for (size_t k = 0; k < traitKeys.size(); ++k)
                gLiveState.latestTraitPackets[traitKeys[k]] = rec;
            while (gLiveState.recentDeltas.size() >= 64)
                gLiveState.recentDeltas.pop_front();
            gLiveState.recentDeltas.push_back(rec);
            gLiveState.lastNotifyUtc = rec.tsUtc;
            gLiveState.notifyCount++;
            WriteWdmLiveStateJson();
        }
    }
    else if (msgType == 0x27U)
    {
        gLiveState.lastKeepaliveUtc = NowUtcIso8601();
        gLiveState.keepaliveCount++;
        WriteWdmLiveStateJson();
    }

    if (payload)
    {
        PacketBuffer::Free(payload);
        payload = NULL;
    }

    uint64_t savedNodeId = FabricState.LocalNodeId;
    FabricState.LocalNodeId = targetDst;
    uint16_t statusCode = (msgType == 0x28U || msgType == 0x27U) ? Common::kStatus_Success : Common::kStatus_UnsupportedMessage;
    WeaveServerBase::SendStatusReport(
        ec, kWeaveProfile_Common, statusCode, WEAVE_NO_ERROR,
        (ec && ec->HasPeerRequestedAck()) ? ExchangeContext::kSendFlag_RequestAck : 0);
    FabricState.LocalNodeId = savedNodeId;
    if (ec)
        ec->Close();
}

static uint16_t gLastSharedCaseKeyIdProbed = 0;

static void MaybeProbeSharedCaseWdm(const IPPacketInfo *pktInfo, const WeaveMessageInfo *msgInfo)
{
    if (!pktInfo || !msgInfo ||
        msgInfo->KeyId == 0U ||
        msgInfo->EncryptionType == kWeaveEncryptionType_None ||
        !IsAllowedDeviceNode(msgInfo->SourceNodeId) ||
        msgInfo->KeyId == gLastSharedCaseKeyIdProbed)
    {
        return;
    }

    gLastSharedCaseKeyIdProbed = msgInfo->KeyId;
    printf("WDM recorded SharedCASE peer keyId=0x%04x\n", static_cast<unsigned>(msgInfo->KeyId));
    fflush(stdout);
}

struct BdxSession {
    bool active = false;
    FILE *fp = NULL;
    std::string tmpPath;
    std::string finalPath;
    std::string fileName;
    uint8_t version = 1;
    uint64_t targetDst = kLogUploadEndpointId;
    uint32_t blocks = 0;
    uint64_t totalBytes = 0;
};

static BdxSession gBdx;
static uint32_t gBdxSeq = 0;
static std::deque<std::string> gBdxFiles;

static std::string GetBdxOutputDir()
{
    const char *statePath = getenv("WYSE_WDM_STATE_PATH");
    if (statePath && *statePath)
    {
        std::string s(statePath);
        size_t slash = s.rfind('/');
        if (slash != std::string::npos && slash > 0)
            return s.substr(0, slash);
    }
    return std::string("/state");
}

static std::string SanitizeBdxFileName(const uint8_t *buf, size_t len)
{
    std::string out;
    size_t cap = (len > 64) ? 64 : len;
    out.reserve(cap);
    for (size_t i = 0; i < cap; ++i)
    {
        unsigned char c = buf[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        out.push_back(ok ? static_cast<char>(c) : '_');
    }
    if (out.empty())
        out = "upload";
    return out;
}

static void CloseBdxSession(bool commit)
{
    if (gBdx.fp != NULL)
    {
        fclose(gBdx.fp);
        gBdx.fp = NULL;
    }
    if (commit && !gBdx.tmpPath.empty() && !gBdx.finalPath.empty())
    {
        chmod(gBdx.tmpPath.c_str(), 0644);
        if (rename(gBdx.tmpPath.c_str(), gBdx.finalPath.c_str()) == 0)
        {
            gBdxFiles.push_back(gBdx.finalPath);
            while (gBdxFiles.size() > 40)
            {
                remove(gBdxFiles.front().c_str());
                gBdxFiles.pop_front();
            }
        }
    }
    else if (!gBdx.tmpPath.empty())
    {
        remove(gBdx.tmpPath.c_str());
    }
    gBdx.active = false;
}

static void HandleBdxTimeout(ExchangeContext *ec)
{
    printf("BDX transfer timed out file=%s blocks=%u bytes=%llu\n",
           gBdx.fileName.c_str(), gBdx.blocks, static_cast<unsigned long long>(gBdx.totalBytes));
    fflush(stdout);
    CloseBdxSession(false);
    if (ec)
        ec->Close();
}

static void HandleBdxBlock(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *,
                           uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    static constexpr uint64_t kMaxBdxBytes = 2ULL * 1024ULL * 1024ULL;
    uint16_t len = payload ? payload->DataLength() : 0;

    if (!gBdx.active || profileId != kWeaveProfile_BDX)
    {
        printf("BDX unexpected block profile=0x%08x msgType=0x%02x active=%u len=%u\n",
               profileId, msgType, gBdx.active ? 1U : 0U, len);
        fflush(stdout);
        if (payload)
            PacketBuffer::Free(payload);
        CloseBdxSession(false);
        if (ec)
            ec->Close();
        return;
    }

    bool isV1 = (msgType == 0x11U || msgType == 0x12U);
    bool isV0 = (msgType == 0x08U || msgType == 0x09U);
    bool isEOF = (msgType == 0x12U || msgType == 0x09U);

    if (!isV1 && !isV0)
    {
        printf("BDX ended msgType=0x%02x file=%s len=%u\n", msgType, gBdx.fileName.c_str(), len);
        LogHexBuffer("BDX control hex=", payload);
        if (payload)
            PacketBuffer::Free(payload);
        CloseBdxSession(false);
        if (ec)
            ec->Close();
        return;
    }

    size_t hdrLen = isV1 ? 4U : 1U;
    if (!payload || len < hdrLen)
    {
        printf("BDX short block msgType=0x%02x len=%u\n", msgType, len);
        fflush(stdout);
        if (payload)
            PacketBuffer::Free(payload);
        CloseBdxSession(false);
        if (ec)
            ec->Close();
        return;
    }

    const uint8_t *p = payload->Start();
    uint32_t ctr = isV1 ? LittleEndian::Get32(p) : static_cast<uint32_t>(p[0]);
    uint16_t chunkLen = static_cast<uint16_t>(len - hdrLen);

    if (chunkLen > 0 && gBdx.totalBytes + chunkLen <= kMaxBdxBytes && gBdx.fp != NULL)
    {
        fwrite(p + hdrLen, 1, chunkLen, gBdx.fp);
        gBdx.totalBytes += chunkLen;
    }
    gBdx.blocks++;
    PacketBuffer::Free(payload);

    uint8_t ackType = isV1 ? (isEOF ? 0x14U : 0x13U) : (isEOF ? 0x0BU : 0x0AU);
    PacketBuffer *ackBuf = PacketBuffer::New();
    if (ackBuf && ec)
    {
        uint8_t *ap = ackBuf->Start();
        if (isV1)
        {
            LittleEndian::Put32(ap, ctr);
            ackBuf->SetDataLength(4U);
        }
        else
        {
            ap[0] = static_cast<uint8_t>(ctr & 0xffU);
            ackBuf->SetDataLength(1U);
        }
        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = gBdx.targetDst;
        uint16_t flags = (ec->Con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck;
        if (!isEOF)
        {
            flags |= ExchangeContext::kSendFlag_ExpectResponse;
            ec->ResponseTimeout = 10000U;
        }
        WEAVE_ERROR err = ec->SendMessage(kWeaveProfile_BDX, ackType, ackBuf, flags);
        FabricState.LocalNodeId = savedNodeId;

        if (isEOF)
        {
            std::string doneFile = gBdx.finalPath;
            uint32_t doneBlocks = gBdx.blocks;
            uint64_t doneBytes = gBdx.totalBytes;
            CloseBdxSession(true);
            printf("BDX transfer complete file=%s blocks=%u bytes=%llu err=%d\n",
                   doneFile.c_str(), doneBlocks, static_cast<unsigned long long>(doneBytes), err);
            fflush(stdout);
            ec->Close();
        }
        else if (err != WEAVE_NO_ERROR)
        {
            printf("BDX BlockAck send err=%d\n", err);
            fflush(stdout);
            CloseBdxSession(false);
            ec->Close();
        }
    }
    else
    {
        if (ackBuf)
            PacketBuffer::Free(ackBuf);
        CloseBdxSession(false);
        if (ec)
            ec->Close();
    }
}

static void HandleBdxMessage(ExchangeContext *ec, const IPPacketInfo *, const WeaveMessageInfo *msgInfo,
                             uint32_t profileId, uint8_t msgType, PacketBuffer *payload)
{
    uint16_t len = payload ? payload->DataLength() : 0;
    if (profileId != kWeaveProfile_BDX || msgType != 0x01U || !payload || len < 6U)
    {
        printf("BDX ignoring profile=0x%08x msgType=0x%02x len=%u\n", profileId, msgType, len);
        fflush(stdout);
        if (payload)
            PacketBuffer::Free(payload);
        if (ec)
        {
            uint64_t savedNodeId = FabricState.LocalNodeId;
            if (msgInfo && msgInfo->DestNodeId != 0ULL)
                FabricState.LocalNodeId = msgInfo->DestNodeId;
            WeaveServerBase::SendStatusReport(
                ec, kWeaveProfile_Common, Common::kStatus_UnsupportedMessage, WEAVE_NO_ERROR,
                (ec->Con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck);
            FabricState.LocalNodeId = savedNodeId;
            ec->Close();
        }
        return;
    }

    const uint8_t *p = payload->Start();
    uint8_t ptcByte = p[0];
    uint8_t version = ptcByte & 0x0fU;
    uint8_t rangeCtl = p[1];
    uint16_t offeredMaxBlock = LittleEndian::Get16(p + 2);
    size_t off = 4U;

    if (rangeCtl & 0x02U)
        off += (rangeCtl & 0x10U) ? 8U : 4U;
    if (rangeCtl & 0x01U)
        off += (rangeCtl & 0x10U) ? 8U : 4U;

    if (off + 2U > len)
    {
        PacketBuffer::Free(payload);
        if (ec)
            ec->Close();
        return;
    }

    uint16_t nameLen = LittleEndian::Get16(p + off);
    off += 2U;
    if (off + nameLen > len)
    {
        PacketBuffer::Free(payload);
        if (ec)
            ec->Close();
        return;
    }

    std::string cleanName = SanitizeBdxFileName(p + off, nameLen);
    PacketBuffer::Free(payload);

    if (gBdx.active)
        CloseBdxSession(false);

    std::string bdxDir = GetBdxOutputDir() + "/bdx";
    mkdir(bdxDir.c_str(), 0755);
    char seqBuf[16];
    snprintf(seqBuf, sizeof(seqBuf), "%05u-", ++gBdxSeq);
    gBdx.finalPath = bdxDir + "/" + seqBuf + cleanName + ".bin";
    gBdx.tmpPath = gBdx.finalPath + ".tmp";
    gBdx.fileName = cleanName;
    gBdx.version = version;
    gBdx.targetDst = (msgInfo && msgInfo->DestNodeId != 0ULL) ? msgInfo->DestNodeId : kLogUploadEndpointId;
    gBdx.blocks = 0;
    gBdx.totalBytes = 0;
    gBdx.fp = fopen(gBdx.tmpPath.c_str(), "wb");
    if (!gBdx.fp)
    {
        fprintf(stderr, "BDX failed to open %s\n", gBdx.tmpPath.c_str());
        if (ec)
            ec->Close();
        return;
    }
    gBdx.active = true;

    uint16_t chosenBlock = (offeredMaxBlock > 0U && offeredMaxBlock < 1024U) ? offeredMaxBlock : 1024U;
    PacketBuffer *respBuf = PacketBuffer::New();
    if (respBuf && ec)
    {
        uint8_t *rp = respBuf->Start();
        rp[0] = static_cast<uint8_t>(0x10U | (version & 0x0fU));
        LittleEndian::Put16(rp + 1, chosenBlock);
        respBuf->SetDataLength(3U);

        ec->OnMessageReceived = HandleBdxBlock;
        ec->OnResponseTimeout = HandleBdxTimeout;
        ec->ResponseTimeout = 10000U;

        uint64_t savedNodeId = FabricState.LocalNodeId;
        FabricState.LocalNodeId = gBdx.targetDst;
        uint16_t flags = ((ec->Con != NULL) ? 0U : ExchangeContext::kSendFlag_RequestAck) |
                         ExchangeContext::kSendFlag_ExpectResponse;
        WEAVE_ERROR err = ec->SendMessage(kWeaveProfile_BDX, 0x02U, respBuf, flags);
        FabricState.LocalNodeId = savedNodeId;
        printf("BDX SendInit accepted file=%s ver=%u maxBlock=%u dst=0x%016llx err=%d\n",
               cleanName.c_str(), static_cast<unsigned>(version),
               static_cast<unsigned>(chosenBlock),
               static_cast<unsigned long long>(gBdx.targetDst), err);
        fflush(stdout);
        if (err != WEAVE_NO_ERROR)
        {
            CloseBdxSession(false);
            ec->Close();
        }
    }
    else
    {
        if (respBuf)
            PacketBuffer::Free(respBuf);
        CloseBdxSession(false);
        if (ec)
            ec->Close();
    }
}

static bool AddServiceTunnelULAs()
{
    InterfaceId tunIf = INET_NULL_INTERFACEID;
    INET_ERROR inetErr = InterfaceNameToId("service-tun0", tunIf);
    if (inetErr != INET_NO_ERROR)
    {
        fprintf(stderr, "InterfaceNameToId(service-tun0) failed: %d\n", inetErr);
        return false;
    }

    uint64_t globalId = WeaveFabricIdToIPv6GlobalId(FabricState.FabricId);
    for (size_t i = 0; i < sizeof(kGatewayEndpoints) / sizeof(kGatewayEndpoints[0]); ++i)
    {
        uint64_t epId = kGatewayEndpoints[i];
        IPAddress addr = IPAddress::MakeULA(globalId, kWeaveSubnetId_Service, WeaveNodeIdToIPv6InterfaceId(epId));
        char addrStr[INET6_ADDRSTRLEN];
        addr.ToString(addrStr, sizeof(addrStr));
        inetErr = InterfaceAddAddress(tunIf, addr, NL_INET_IPV6_MAX_PREFIX_LEN);
        if (inetErr != INET_NO_ERROR)
        {
            fprintf(stderr, "InterfaceAddAddress(%s) failed: %d\n", addrStr, inetErr);
            return false;
        }
        printf("Added service-tun0 ULA %s/128 for endpoint 0x%016" PRIx64 "\n", addrStr, epId);
    }
    fflush(stdout);
    return true;
}

static bool ParseV2Args(int argc, char **argv, std::vector<char *> &filteredArgv)
{
    if (const char *envRole = getenv("WYSE_ROLE"))
        gConfig.role = envRole;
    if (const char *envCertDir = getenv("WYSE_CERT_DIR"))
        gConfig.certDir = envCertDir;
    if (const char *envHost = getenv("WYSE_ADVERTISE_HOST"))
        gConfig.advertiseHost = envHost;
    if (const char *envGwHost = getenv("WYSE_GATEWAY_HOST"))
        gConfig.gatewayHost = envGwHost;
    if (const char *envPairHost = getenv("WYSE_PAIRING_HOST"))
        gConfig.pairingHost = envPairHost;
    if (const char *envGwPort = getenv("WYSE_GATEWAY_PORT"))
        gConfig.gatewayPort = static_cast<uint16_t>(strtoul(envGwPort, NULL, 10));
    if (const char *envPairPort = getenv("WYSE_PAIRING_PORT"))
        gConfig.pairingPort = static_cast<uint16_t>(strtoul(envPairPort, NULL, 10));
    if (const char *envGuard = getenv("WYSE_ALLOWED_GUARD_NODE_ID"))
    {
        if (strcmp(envGuard, "*") == 0 || strcmp(envGuard, "any") == 0 || strcmp(envGuard, "0") == 0)
            gConfig.allowAnyGuard = true;
        else
            gConfig.allowedGuardId = strtoull(envGuard, NULL, 16);
    }
    if (const char *envPeers = getenv("WYSE_ALLOWED_PEER_IDS"))
    {
        const char *p = envPeers;
        while (*p)
        {
            while (*p == ',' || *p == ' ')
                ++p;
            if (!*p)
                break;
            char *endp = NULL;
            uint64_t peerId = strtoull(p, &endp, 16);
            if (peerId != 0ULL)
                gConfig.allowedPeerIds.insert(peerId);
            p = (endp && endp > p) ? endp : (p + 1);
        }
    }

    filteredArgv.push_back(argv[0]);
    for (int i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--role") == 0 && i + 1 < argc)
            gConfig.role = argv[++i];
        else if (strcmp(argv[i], "--cert-dir") == 0 && i + 1 < argc)
            gConfig.certDir = argv[++i];
        else if (strcmp(argv[i], "--advertise-host") == 0 && i + 1 < argc)
            gConfig.advertiseHost = argv[++i];
        else if (strcmp(argv[i], "--gateway-host") == 0 && i + 1 < argc)
            gConfig.gatewayHost = argv[++i];
        else if (strcmp(argv[i], "--pairing-host") == 0 && i + 1 < argc)
            gConfig.pairingHost = argv[++i];
        else if (strcmp(argv[i], "--gateway-port") == 0 && i + 1 < argc)
            gConfig.gatewayPort = static_cast<uint16_t>(strtoul(argv[++i], NULL, 10));
        else if (strcmp(argv[i], "--pairing-port") == 0 && i + 1 < argc)
            gConfig.pairingPort = static_cast<uint16_t>(strtoul(argv[++i], NULL, 10));
        else if (strcmp(argv[i], "--allowed-guard") == 0 && i + 1 < argc)
        {
            const char *val = argv[++i];
            if (strcmp(val, "*") == 0 || strcmp(val, "any") == 0 || strcmp(val, "0") == 0)
                gConfig.allowAnyGuard = true;
            else
                gConfig.allowedGuardId = strtoull(val, NULL, 16);
        }
        else
        {
            filteredArgv.push_back(argv[i]);
        }
    }
    filteredArgv.push_back(NULL);

    return gConfig.role == "directory" || gConfig.role == "pairing" || gConfig.role == "gateway";
}

} // namespace

int main(int argc, char **argv)
{
    std::vector<char *> filteredArgv;
    if (!ParseV2Args(argc, argv, filteredArgv))
    {
        fprintf(stderr, "Usage: %s --role <directory|pairing|gateway> [weave-options...]\n", argv[0]);
        return 2;
    }

    if ((gConfig.role == "pairing" || gConfig.role == "gateway"))
    {
        const char *database = getenv("GUARD_ENROLLMENT_DB");
        if (!database || !*database)
        {
            fprintf(stderr, "GUARD_ENROLLMENT_DB is required for role %s\n", gConfig.role.c_str());
            return 2;
        }
    }

    InitToolCommon();
    SetSignalHandler(DoneOnHandleSIGUSR1);

    OptionSet *options[] = { &gNetworkOptions, &gWeaveNodeOptions, &gCASEOptions, &gDeviceDescOptions, NULL };
    int filteredArgc = static_cast<int>(filteredArgv.size()) - 1;
    if (!ParseArgs("wyse-owner-service-v2", filteredArgc, filteredArgv.data(), options) ||
        !ResolveWeaveNetworkOptions("wyse-owner-service-v2", gWeaveNodeOptions, gNetworkOptions) ||
        !gCASEOptions.NodeCert || !gCASEOptions.NodePrivateKey)
    {
        fprintf(stderr, "Failed to parse OpenWeave arguments or node credentials\n");
        return 2;
    }

    if (gConfig.role == "gateway" && !gMultiCASEAuth.LoadFromDir(gConfig.certDir))
    {
        return 2;
    }

    InitSystemLayer();
    InitNetwork();
    InitWeaveStack(true, true);
    SecurityMgr.SetCASEAuthDelegate(&gMultiCASEAuth);

    MockPairingServer pairing;
    bool startedTunnel = false;
    bool startedPairing = false;
    WEAVE_ERROR err = WEAVE_NO_ERROR;

    if (gConfig.role == "directory")
    {
        err = ExchangeMgr.RegisterUnsolicitedMessageHandler(
            kWeaveProfile_ServiceDirectory, kMsgType_ServiceEndpointQuery, HandleDirectoryQuery, NULL);
        if (err != WEAVE_NO_ERROR)
        {
            fprintf(stderr, "Failed to register directory handler: %d\n", err);
            return 2;
        }
    }
    else if (gConfig.role == "pairing")
    {
        err = pairing.Init(&ExchangeMgr);
        if (err != WEAVE_NO_ERROR)
        {
            fprintf(stderr, "Failed to init pairing server: %d\n", err);
            return 2;
        }
        startedPairing = true;
    }
    else if (gConfig.role == "gateway")
    {
        FabricState.AcceptServiceEndpoints = true;
        MessageLayer.IncomingConIdleTimeout = 0;
        SecurityMgr.IdleSessionTimeout = 0;

        err = gTunServer.Init(&ExchangeMgr);
        if (err != WEAVE_NO_ERROR)
        {
            fprintf(stderr, "gTunServer.Init failed: %d (%s)\n", err, nl::ErrorStr(err));
            return 2;
        }
        startedTunnel = true;

        if (!AddServiceTunnelULAs())
        {
            gTunServer.Shutdown();
            return 2;
        }

        err = pairing.Init(&ExchangeMgr);
        if (err != WEAVE_NO_ERROR)
        {
            fprintf(stderr, "Gateway pairing.Init failed: %d (%s)\n", err, nl::ErrorStr(err));
            gTunServer.Shutdown();
            return 2;
        }
        startedPairing = true;

        ExchangeMgr.RegisterUnsolicitedMessageHandler(kWeaveProfile_WDM, HandleWdmMessage, NULL);
        ExchangeMgr.RegisterUnsolicitedMessageHandler(kWeaveProfile_BDX, HandleBdxMessage, NULL);
        ExchangeMgr.RegisterUnsolicitedMessageHandler(kWeaveProfile_Time, HandleDiagnosticProfile, NULL);
        {
            GuardSettingsConfig initCfg;
            if (LoadGuardSettings(GetGuardSettingsPath(), initCfg) && initCfg.valid)
                SyncDynamicDetectsFromConfig(initCfg);
            WriteDetectsWdmStateJson();
        }
        SystemLayer.StartTimer(1000U, CheckSettingsReloadTimer, NULL);
        SystemLayer.StartTimer(250U, CheckCommandQueueTimer, NULL);
    }

    printf("Owner v2 %s ready (node=0x%016" PRIx64 " fabric=0x%016" PRIx64 " ip4=%u ip6=%u acceptServiceEps=%u)\n",
           gConfig.role.c_str(), FabricState.LocalNodeId, FabricState.FabricId,
           MessageLayer.IPv4ListenEnabled(), MessageLayer.IPv6ListenEnabled(),
           FabricState.AcceptServiceEndpoints ? 1U : 0U);
    fflush(stdout);

    ServiceNetworkUntil(&Done);

    if (startedPairing)
        pairing.Shutdown();
    if (startedTunnel)
        gTunServer.Shutdown();
    ShutdownWeaveStack();
    ShutdownNetwork();
    ShutdownSystemLayer();
    return 0;
}
