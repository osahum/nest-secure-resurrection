#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "ToolCommon.h"
#include "MockDDServer.h"
#include <Weave/Core/WeaveEncoding.h>
#include <Weave/Core/WeaveTLV.h>
#include <Weave/Profiles/WeaveProfiles.h>
#include <Weave/Profiles/common/CommonProfile.h>
#include <Weave/Profiles/device-description/DeviceDescription.h>
#include <Weave/Profiles/echo/WeaveEcho.h>
#include <Weave/Profiles/security/WeaveCASE.h>
#include <Weave/Profiles/service-directory/ServiceDirectory.h>
#include <Weave/Profiles/service-provisioning/ServiceProvisioning.h>
#include <Weave/Profiles/weave-tunneling/WeaveTunnelAgent.h>
#include <Weave/Support/CodeUtils.h>

using namespace nl::Inet;
using namespace nl::Weave;
using namespace nl::Weave::TLV;
using namespace nl::Weave::Encoding;
using namespace nl::Weave::Profiles;
using namespace nl::Weave::Profiles::Security;
using namespace nl::Weave::Profiles::Security::CASE;
using namespace nl::Weave::Profiles::ServiceDirectory;
using namespace nl::Weave::Profiles::ServiceProvisioning;
using namespace nl::Weave::Profiles::WeaveTunnel;
using namespace nl::Weave::Profiles::DeviceDescription;

namespace {

static std::vector<uint8_t> gServiceConfigBuf;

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

static WEAVE_ERROR RootDirAccessor(uint8_t *rootDirBuf, uint16_t rootDirBufSize)
{
    WEAVE_ERROR err = WEAVE_NO_ERROR;
    TLVReader reader;
    TLVType container;
    uint64_t directoryEndpointId = 0;
    uint8_t numHostPortEntries = 0;
    uint8_t *p = rootDirBuf;

    reader.Init(gServiceConfigBuf.data(), static_cast<uint32_t>(gServiceConfigBuf.size()));
    reader.ImplicitProfileId = kWeaveProfile_ServiceProvisioning;

    err = reader.Next(kTLVType_Structure, ProfileTag(kWeaveProfile_ServiceProvisioning, ServiceProvisioning::kTag_ServiceConfig));
    SuccessOrExit(err);

    err = reader.EnterContainer(container);
    SuccessOrExit(err);

    err = reader.Next(kTLVType_Array, ContextTag(ServiceProvisioning::kTag_ServiceConfig_CACerts));
    SuccessOrExit(err);

    err = reader.Next(kTLVType_Structure, ContextTag(ServiceProvisioning::kTag_ServiceConfig_DirectoryEndPoint));
    SuccessOrExit(err);

    err = reader.EnterContainer(container);
    SuccessOrExit(err);

    err = reader.Next(kTLVType_UnsignedInteger, ContextTag(ServiceProvisioning::kTag_ServiceEndPoint_Id));
    SuccessOrExit(err);

    err = reader.Get(directoryEndpointId);
    SuccessOrExit(err);

    err = reader.Next(kTLVType_Array, ContextTag(ServiceProvisioning::kTag_ServiceEndPoint_Addresses));
    SuccessOrExit(err);

    err = reader.EnterContainer(container);
    SuccessOrExit(err);

    Write8(p, 0x40);
    LittleEndian::Write64(p, directoryEndpointId);

    while (numHostPortEntries < 7 && (err = reader.Next()) == WEAVE_NO_ERROR)
    {
        const uint8_t *hostName = NULL;
        uint32_t hostNameLen = 0;
        uint16_t port = WEAVE_PORT;
        TLVType addrContainer;

        err = reader.EnterContainer(addrContainer);
        SuccessOrExit(err);

        err = reader.Next(kTLVType_UTF8String, ContextTag(ServiceProvisioning::kTag_ServiceEndPointAddress_HostName));
        SuccessOrExit(err);
        err = reader.GetDataPtr(hostName);
        SuccessOrExit(err);
        hostNameLen = reader.GetLength();

        err = reader.Next(kTLVType_UnsignedInteger, ContextTag(ServiceProvisioning::kTag_ServiceEndPointAddress_Port));
        if (err == WEAVE_END_OF_TLV)
        {
            port = WEAVE_PORT;
            err = WEAVE_NO_ERROR;
        }
        else
        {
            SuccessOrExit(err);
            err = reader.Get(port);
            SuccessOrExit(err);
        }

        VerifyOrExit((rootDirBuf + rootDirBufSize - p) >= static_cast<ptrdiff_t>(4 + hostNameLen),
                     err = WEAVE_ERROR_BUFFER_TOO_SMALL);
        Write8(p, 0x08);
        Write8(p, static_cast<uint8_t>(hostNameLen));
        memcpy(p, hostName, hostNameLen);
        p += hostNameLen;
        LittleEndian::Write16(p, port);
        numHostPortEntries++;

        err = reader.ExitContainer(addrContainer);
        SuccessOrExit(err);
    }
    if (err == WEAVE_END_OF_TLV)
        err = WEAVE_NO_ERROR;
    SuccessOrExit(err);

    VerifyOrExit(numHostPortEntries >= 1, err = WEAVE_ERROR_INVALID_ARGUMENT);
    *rootDirBuf = static_cast<uint8_t>(*rootDirBuf + numHostPortEntries);

exit:
    return err;
}

class SimSpDelegate : public ServiceProvisioningDelegate
{
public:
    bool pairDone = false;
    WEAVE_ERROR pairLocalErr = WEAVE_NO_ERROR;
    uint32_t pairStatusProfile = 0;
    uint16_t pairStatusCode = 0;

    WEAVE_ERROR HandleRegisterServicePairAccount(RegisterServicePairAccountMessage &) __OVERRIDE { return WEAVE_ERROR_NOT_IMPLEMENTED; }
    WEAVE_ERROR HandleUpdateService(UpdateServiceMessage &) __OVERRIDE { return WEAVE_ERROR_NOT_IMPLEMENTED; }
    WEAVE_ERROR HandleUnregisterService(uint64_t) __OVERRIDE { return WEAVE_ERROR_NOT_IMPLEMENTED; }

    void HandlePairDeviceToAccountResult(WEAVE_ERROR localErr, uint32_t serverStatusProfileId, uint16_t serverStatusCode) __OVERRIDE
    {
        pairDone = true;
        pairLocalErr = localErr;
        pairStatusProfile = serverStatusProfileId;
        pairStatusCode = serverStatusCode;
        printf("SIMULATED_GUARD: PairDeviceToAccount result localErr=%d (%s) status=0x%x:%u\n",
               localErr, nl::ErrorStr(localErr), serverStatusProfileId, serverStatusCode);
        fflush(stdout);
    }

    void EnforceAccessControl(ExchangeContext *, uint32_t, uint8_t, const WeaveMessageInfo *, AccessControlResult &result) __OVERRIDE
    {
        result = kAccessControlResult_Accepted;
    }
};

struct BindingCtx {
    bool ready = false;
    bool failed = false;
    WEAVE_ERROR err = WEAVE_NO_ERROR;
    uint32_t statusProfile = 0;
    uint16_t statusCode = 0;
};

static void OnBindingEvent(void *appState, Binding::EventType eventType,
                           const Binding::InEventParam &inParam, Binding::OutEventParam &outParam)
{
    BindingCtx *ctx = static_cast<BindingCtx *>(appState);
    switch (eventType)
    {
    case Binding::kEvent_BindingReady:
        ctx->ready = true;
        break;
    case Binding::kEvent_PrepareFailed:
        ctx->failed = true;
        ctx->err = inParam.PrepareFailed.Reason;
        if (inParam.PrepareFailed.StatusReport != NULL)
        {
            ctx->statusProfile = inParam.PrepareFailed.StatusReport->mProfileId;
            ctx->statusCode = inParam.PrepareFailed.StatusReport->mStatusCode;
        }
        printf("SIMULATED_GUARD: Binding PrepareFailed err=%d (%s) status=0x%x:%u\n",
               ctx->err, nl::ErrorStr(ctx->err), ctx->statusProfile, ctx->statusCode);
        fflush(stdout);
        break;
    default:
        Binding::DefaultEventHandler(appState, eventType, inParam, outParam);
        break;
    }
}

static void WaitUntil(bool (*pred)(void *), void *ctx, uint32_t timeoutMs)
{
    uint32_t elapsed = 0;
    while (!Done && !pred(ctx) && elapsed < timeoutMs)
    {
        struct timeval sleepTime = { 0, 50000 };
        ServiceNetwork(sleepTime);
        elapsed += 50;
    }
}

static bool TunnelEstablishedPred(void *ctx)
{
    return static_cast<WeaveTunnelAgent *>(ctx)->GetWeaveTunnelAgentState() ==
           WeaveTunnelAgent::kState_PrimaryTunModeEstablished;
}

static bool BindingDonePred(void *ctx)
{
    BindingCtx *b = static_cast<BindingCtx *>(ctx);
    return b->ready || b->failed;
}

static bool PairDonePred(void *ctx)
{
    return static_cast<SimSpDelegate *>(ctx)->pairDone;
}

class TrustCustomCACASEAuth : public WeaveCASEAuthDelegate
{
public:
    std::vector<uint8_t> trustCaBuf;

#if WEAVE_CONFIG_LEGACY_CASE_AUTH_DELEGATE
    WEAVE_ERROR GetNodeCertInfo(bool isInitiator, uint8_t *buf, uint16_t bufSize, uint16_t &certInfoLen) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).GetNodeCertInfo(isInitiator, buf, bufSize, certInfoLen);
    }
    WEAVE_ERROR GetNodePrivateKey(bool isInitiator, const uint8_t *&key, uint16_t &keyLen) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).GetNodePrivateKey(isInitiator, key, keyLen);
    }
    WEAVE_ERROR ReleaseNodePrivateKey(const uint8_t *key) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).ReleaseNodePrivateKey(key);
    }
    WEAVE_ERROR GetNodePayload(bool isInitiator, uint8_t *buf, uint16_t bufSize, uint16_t &payloadLen) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).GetNodePayload(isInitiator, buf, bufSize, payloadLen);
    }
    WEAVE_ERROR BeginCertValidation(bool isInitiator, WeaveCertificateSet &certSet, ValidationContext &validCtx) __OVERRIDE
    {
        WEAVE_ERROR err = static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).BeginCertValidation(isInitiator, certSet, validCtx);
        if (err == WEAVE_NO_ERROR && !trustCaBuf.empty())
        {
            WeaveCertificateData *cert = NULL;
            err = certSet.LoadCert(trustCaBuf.data(), static_cast<uint16_t>(trustCaBuf.size()), 0, cert);
            if (err == WEAVE_NO_ERROR && cert != NULL)
                cert->CertFlags |= kCertFlag_IsTrusted;
        }
        return err;
    }
    WEAVE_ERROR HandleCertValidationResult(bool isInitiator, WEAVE_ERROR &validRes, WeaveCertificateData *peerCert,
                                           uint64_t peerNodeId, WeaveCertificateSet &certSet, ValidationContext &validCtx) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).HandleCertValidationResult(
            isInitiator, validRes, peerCert, peerNodeId, certSet, validCtx);
    }
    WEAVE_ERROR EndCertValidation(WeaveCertificateSet &certSet, ValidationContext &validCtx) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).EndCertValidation(certSet, validCtx);
    }
#else
    WEAVE_ERROR EncodeNodeCertInfo(const BeginSessionContext &msgCtx, TLVWriter &writer) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).EncodeNodeCertInfo(msgCtx, writer);
    }
    WEAVE_ERROR GenerateNodeSignature(const BeginSessionContext &msgCtx, const uint8_t *msgHash, uint8_t msgHashLen,
                                      TLVWriter &writer, uint64_t tag) __OVERRIDE
    {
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
        if (err == WEAVE_NO_ERROR && !trustCaBuf.empty())
        {
            WeaveCertificateData *cert = NULL;
            err = certSet.LoadCert(trustCaBuf.data(), static_cast<uint16_t>(trustCaBuf.size()), 0, cert);
            if (err == WEAVE_NO_ERROR && cert != NULL)
                cert->CertFlags |= kCertFlag_IsTrusted;
        }
        return err;
    }
    WEAVE_ERROR HandleValidationResult(const BeginSessionContext &msgCtx, ValidationContext &validCtx,
                                       WeaveCertificateSet &certSet, WEAVE_ERROR &validRes) __OVERRIDE
    {
        return static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).HandleValidationResult(msgCtx, validCtx, certSet, validRes);
    }
    void EndValidation(const BeginSessionContext &msgCtx, ValidationContext &validCtx,
                       WeaveCertificateSet &certSet) __OVERRIDE
    {
        static_cast<WeaveCASEAuthDelegate &>(gCASEOptions).EndValidation(msgCtx, validCtx, certSet);
    }
#endif
};

struct AccessTokenEchoState {
    bool connected = false;
    bool failed = false;
    bool echoDone = false;
    WEAVE_ERROR err = WEAVE_NO_ERROR;
};

static AccessTokenEchoState gAtState;

static void OnAtConComplete(WeaveConnection *con, WEAVE_ERROR conErr)
{
    gAtState.err = conErr;
    if (conErr == WEAVE_NO_ERROR)
        gAtState.connected = true;
    else
        gAtState.failed = true;
}

static void OnAtEchoResp(uint64_t, IPAddress, PacketBuffer *)
{
    gAtState.echoDone = true;
}

static bool AtConPred(void *) { return gAtState.connected || gAtState.failed; }
static bool AtEchoPred(void *) { return gAtState.echoDone; }

} // namespace

int main(int argc, char **argv)
{
    bool accessTokenClientMode = false;
    std::string targetAddrStr;
    uint64_t targetNodeId = 0x18b4300000000001ULL;
    std::string trustCaPath;
    std::string serviceConfigPath;
    std::string accountId = "my-home";
    std::string pairingToken;
    std::string readyFile;
    uint64_t serviceId = 0x18b4300100000001ULL;
    std::vector<char *> filtered;

    filtered.push_back(argv[0]);
    for (int i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--access-token-client") == 0)
            accessTokenClientMode = true;
        else if (strcmp(argv[i], "--target-addr") == 0 && i + 1 < argc)
            targetAddrStr = argv[++i];
        else if (strcmp(argv[i], "--target-node") == 0 && i + 1 < argc)
            targetNodeId = strtoull(argv[++i], NULL, 16);
        else if (strcmp(argv[i], "--trust-ca") == 0 && i + 1 < argc)
            trustCaPath = argv[++i];
        else if (strcmp(argv[i], "--service-config") == 0 && i + 1 < argc)
            serviceConfigPath = argv[++i];
        else if (strcmp(argv[i], "--account-id") == 0 && i + 1 < argc)
            accountId = argv[++i];
        else if (strcmp(argv[i], "--pairing-token") == 0 && i + 1 < argc)
            pairingToken = argv[++i];
        else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc)
            readyFile = argv[++i];
        else if (strcmp(argv[i], "--service-id") == 0 && i + 1 < argc)
            serviceId = strtoull(argv[++i], NULL, 16);
        else
            filtered.push_back(argv[i]);
    }
    filtered.push_back(NULL);

    if (accessTokenClientMode)
    {
        if (targetAddrStr.empty() || trustCaPath.empty())
        {
            fprintf(stderr, "Usage: %s --access-token-client --target-addr <ip> --trust-ca <path> [weave-opts]\n", argv[0]);
            return 2;
        }
        TrustCustomCACASEAuth customAuth;
        if (!ReadBinaryFile(trustCaPath, customAuth.trustCaBuf))
        {
            fprintf(stderr, "Failed to read trust CA: %s\n", trustCaPath.c_str());
            return 2;
        }
        InitToolCommon();
        OptionSet *options[] = { &gNetworkOptions, &gWeaveNodeOptions, &gCASEOptions, &gDeviceDescOptions, NULL };
        int filteredArgc = static_cast<int>(filtered.size()) - 1;
        if (!ParseArgs("test_simulated_guard_enrollment", filteredArgc, filtered.data(), options) ||
            !ResolveWeaveNetworkOptions("test_simulated_guard_enrollment", gWeaveNodeOptions, gNetworkOptions))
        {
            return 2;
        }
        InitSystemLayer();
        InitNetwork();
        InitWeaveStack(false, true);
        SecurityMgr.SetCASEAuthDelegate(&customAuth);

        IPAddress targetIp;
        if (!IPAddress::FromString(targetAddrStr.c_str(), targetIp))
            return 2;

        WeaveConnection *con = MessageLayer.NewConnection();
        if (!con)
            return 1;
        con->OnConnectionComplete = OnAtConComplete;
        WEAVE_ERROR cerr = con->Connect(targetNodeId, kWeaveAuthMode_CASE_Device, targetIp, WEAVE_PORT, INET_NULL_INTERFACEID);
        if (cerr != WEAVE_NO_ERROR)
        {
            fprintf(stderr, "AccessToken Connect failed: %d\n", cerr);
            return 1;
        }
        WaitUntil(AtConPred, NULL, 10000);
        if (!gAtState.connected)
        {
            fprintf(stderr, "AccessToken CASE session failed: %d (%s)\n", gAtState.err, nl::ErrorStr(gAtState.err));
            return 1;
        }

        WeaveEchoClient echoClient;
        echoClient.Init(&ExchangeMgr);
        echoClient.EncryptionType = con->DefaultEncryptionType;
        echoClient.KeyId = con->DefaultKeyId;
        echoClient.OnEchoResponseReceived = OnAtEchoResp;

        PacketBuffer *msg = PacketBuffer::New();
        const char ping[] = "ACCESS_TOKEN_OK";
        memcpy(msg->Start(), ping, sizeof(ping) - 1);
        msg->SetDataLength(sizeof(ping) - 1);
        cerr = echoClient.SendEchoRequest(con, msg);
        if (cerr != WEAVE_NO_ERROR)
        {
            fprintf(stderr, "SendEchoRequest failed: %d\n", cerr);
            return 1;
        }
        WaitUntil(AtEchoPred, NULL, 10000);
        con->Close();
        echoClient.Shutdown();
        ShutdownWeaveStack();
        ShutdownNetwork();
        ShutdownSystemLayer();
        if (!gAtState.echoDone)
        {
            fprintf(stderr, "Timed out waiting for CASE_AccessToken Echo response\n");
            return 1;
        }
        printf("CASE_ACCESS_TOKEN_ECHO_OK\n");
        return 0;
    }

    if (serviceConfigPath.empty() || pairingToken.size() != 64)
    {
        fprintf(stderr, "Usage: %s --service-config <path> --pairing-token <64char> [--ready-file <path>] [weave-opts]\n", argv[0]);
        return 2;
    }

    if (!ReadBinaryFile(serviceConfigPath, gServiceConfigBuf))
    {
        fprintf(stderr, "Failed to read service config: %s\n", serviceConfigPath.c_str());
        return 2;
    }

    InitToolCommon();
    SetSignalHandler(DoneOnHandleSIGUSR1);

    OptionSet *options[] = { &gNetworkOptions, &gWeaveNodeOptions, &gCASEOptions, &gDeviceDescOptions, NULL };
    int filteredArgc = static_cast<int>(filtered.size()) - 1;
    if (!ParseArgs("test_simulated_guard_enrollment", filteredArgc, filtered.data(), options) ||
        !ResolveWeaveNetworkOptions("test_simulated_guard_enrollment", gWeaveNodeOptions, gNetworkOptions))
    {
        return 2;
    }

    gCASEOptions.ServiceConfig = gServiceConfigBuf.data();
    gCASEOptions.ServiceConfigLength = static_cast<uint16_t>(gServiceConfigBuf.size());

    InitSystemLayer();
    InitNetwork();
    InitWeaveStack(true, true);

    MockDeviceDescriptionServer ddServer;
    WeaveEchoServer echoServer;
    if (ddServer.Init(&ExchangeMgr) != WEAVE_NO_ERROR || echoServer.Init(&ExchangeMgr) != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "Failed to init MockDDServer or WeaveEchoServer\n");
        return 1;
    }

    static uint8_t dirCache[2048];
    WeaveServiceManager svcMgr;
    WEAVE_ERROR err = svcMgr.init(&ExchangeMgr, dirCache, sizeof(dirCache), RootDirAccessor,
                                  kWeaveAuthMode_CASE_ServiceEndPoint, NULL, NULL, NULL);
    if (err != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "svcMgr.init failed: %d (%s)\n", err, nl::ErrorStr(err));
        return 1;
    }

    WeaveTunnelAgent tunAgent;
    err = tunAgent.Init(&Inet, &ExchangeMgr, 0x18B4300200000011ULL,
                        kWeaveAuthMode_CASE_ServiceEndPoint, &svcMgr, "weave-tun0");
    if (err != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "tunAgent.Init failed: %d (%s)\n", err, nl::ErrorStr(err));
        return 1;
    }

    err = tunAgent.StartServiceTunnel();
    if (err != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "tunAgent.StartServiceTunnel failed: %d (%s)\n", err, nl::ErrorStr(err));
        return 1;
    }

    WaitUntil(TunnelEstablishedPred, &tunAgent, 15000);
    if (!TunnelEstablishedPred(&tunAgent))
    {
        fprintf(stderr, "SIMULATED_GUARD: FAIL tunnel did not reach PrimaryTunModeEstablished (state=%d)\n",
                tunAgent.GetWeaveTunnelAgentState());
        return 1;
    }
    printf("SIMULATED_GUARD: Directory + TunnelOpenV2 established (weave-tun0)\n");
    fflush(stdout);

    const uint64_t expectedEps[] = {
        0x18B4300200000011ULL,
        0x18B4300200000012ULL,
        0x18B4300200000010ULL,
        0x18B4300200000003ULL,
        0x18B4300200000005ULL,
    };
    for (size_t i = 0; i < sizeof(expectedEps) / sizeof(expectedEps[0]); ++i)
    {
        nl::Weave::HostPortList hpl;
        err = svcMgr.lookup(expectedEps[i], &hpl);
        if (err != WEAVE_NO_ERROR)
        {
            fprintf(stderr, "SIMULATED_GUARD: FAIL svcMgr.lookup(0x%016" PRIx64 ") err=%d\n", expectedEps[i], err);
            return 1;
        }
    }
    printf("SIMULATED_GUARD: All 5 directory endpoints resolved via ServiceDirectory\n");
    fflush(stdout);

    ServiceProvisioningServer spServer;
    SimSpDelegate spDelegate;
    err = spServer.Init(&ExchangeMgr);
    if (err != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "spServer.Init failed: %d\n", err);
        return 1;
    }
    spServer.SetDelegate(&spDelegate);

    BindingCtx bctx;
    Binding *binding = ExchangeMgr.NewBinding(OnBindingEvent, &bctx);
    if (!binding)
    {
        fprintf(stderr, "NewBinding returned NULL\n");
        return 1;
    }

    err = binding->BeginConfiguration()
              .Target_ServiceEndpoint(0x18B4300200000010ULL)
              .Transport_UDP_WRM()
              .Exchange_ResponseTimeoutMsec(10000)
              .Security_SharedCASESession()
              .PrepareBinding();
    if (err != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "PrepareBinding failed: %d (%s)\n", err, nl::ErrorStr(err));
        return 1;
    }

    WaitUntil(BindingDonePred, &bctx, 15000);
    if (!bctx.ready)
    {
        fprintf(stderr, "SIMULATED_GUARD: FAIL SharedCASESession binding not ready\n");
        return 1;
    }
    printf("SIMULATED_GUARD: SharedCASESession with 0x18B4300200000012 ready\n");
    fflush(stdout);

    WeaveDeviceDescriptor devDesc;
    gDeviceDescOptions.GetDeviceDesc(devDesc);
    devDesc.DeviceId = FabricState.LocalNodeId;
    devDesc.FabricId = FabricState.FabricId;
    uint8_t devDescBuf[128];
    uint32_t devDescLen = 0;
    err = WeaveDeviceDescriptor::EncodeTLV(devDesc, devDescBuf, sizeof(devDescBuf), devDescLen);
    if (err != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "EncodeTLV device desc failed: %d\n", err);
        return 1;
    }

    err = spServer.SendPairDeviceToAccountRequest(
        binding, serviceId, FabricState.FabricId,
        accountId.data(), static_cast<uint16_t>(accountId.size()),
        reinterpret_cast<const uint8_t *>(pairingToken.data()), static_cast<uint16_t>(pairingToken.size()),
        NULL, 0, devDescBuf, static_cast<uint16_t>(devDescLen));
    if (err != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "SendPairDeviceToAccountRequest failed: %d (%s)\n", err, nl::ErrorStr(err));
        return 1;
    }

    WaitUntil(PairDonePred, &spDelegate, 15000);
    binding->Close();

    if (!spDelegate.pairDone || spDelegate.pairLocalErr != WEAVE_NO_ERROR)
    {
        fprintf(stderr, "SIMULATED_GUARD: FAIL PairDeviceToAccount did not succeed\n");
        return 1;
    }

    printf("SIMULATED_GUARD: PairDeviceToAccount succeeded! Waiting for CASE_AccessToken verification...\n");
    fflush(stdout);
    if (!readyFile.empty())
    {
        FILE *rf = fopen(readyFile.c_str(), "w");
        if (rf)
        {
            fprintf(rf, "ready\n");
            fclose(rf);
        }
    }

    ServiceNetworkUntil(&Done);

    echoServer.Shutdown();
    ddServer.Shutdown();
    spServer.Shutdown();
    tunAgent.Shutdown();
    ShutdownWeaveStack();
    ShutdownNetwork();
    ShutdownSystemLayer();
    return 0;
}
