/*
 * otrace.c - OpenTrace WFP capture driver (M1, observe mode).
 *
 * Registers WFP callouts at the ALE connect/recv-accept layers so the engine
 * sees every TCP/UDP flow on the machine together with the owning process id,
 * regardless of whether the application uses a proxy. This is the foundation
 * the redirect data path (OTRACE_MODE_REDIRECT) is built on.
 *
 * Names are ours end to end: driver otrace.sys, service otracedrv,
 * device \Device\OTrace, callouts "OTrace ...".
 *
 * Build: see build.ps1 (WDK + MSVC). Sign: see sign.ps1.
 */

/*
 * ndis.h and fwpsk.h expect the driver to declare the NDIS version it targets;
 * NDIS_SUPPORT_NDIS6 gates the NET_BUFFER_LIST definitions fwpsk.h needs.
 */
#ifndef NDIS_SUPPORT_NDIS6
#define NDIS_SUPPORT_NDIS6   1
#define NDIS_SUPPORT_NDIS61  1
#define NDIS_SUPPORT_NDIS620 1
#define NDIS_SUPPORT_NDIS630 1
#define NDIS_SUPPORT_NDIS640 1
#endif

#include <ntddk.h>
#include <initguid.h>
#include <fwpsk.h>
#include <fwpmk.h>

#include "otrace.h"

#pragma comment(lib, "fwpkclnt.lib")

/* ------------------------------------------------------------------ */
/* identifiers                                                         */
/* ------------------------------------------------------------------ */

/* {b7f1c0a0-1e2d-4a55-9c31-6a2f4d8e0011} */
DEFINE_GUID(OTRACE_PROVIDER, 0xb7f1c0a0, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);

/* {b7f1c0a1-1e2d-4a55-9c31-6a2f4d8e0011} */
DEFINE_GUID(OTRACE_SUBLAYER, 0xb7f1c0a1, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);

/* {b7f1c0b0-...} connect v4 / v6, recv-accept v4 / v6 */
DEFINE_GUID(OTRACE_CALLOUT_CONNECT_V4, 0xb7f1c0b0, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);
DEFINE_GUID(OTRACE_CALLOUT_CONNECT_V6, 0xb7f1c0b1, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);
DEFINE_GUID(OTRACE_CALLOUT_ACCEPT_V4, 0xb7f1c0b2, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);
DEFINE_GUID(OTRACE_CALLOUT_ACCEPT_V6, 0xb7f1c0b3, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);

/*
 * Redirect callouts are separate from the observing ones on purpose. They are
 * TERMINATING, which is required to modify the connection, and a terminating
 * callout on an ALE authorization layer must always reach a decision. Keeping
 * them distinct means the always-on observation path stays non-terminating and
 * cannot affect traffic.
 */
DEFINE_GUID(OTRACE_CALLOUT_REDIRECT_V4, 0xb7f1c0b4, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);
DEFINE_GUID(OTRACE_CALLOUT_REDIRECT_V6, 0xb7f1c0b5, 0x1e2d, 0x4a55, 0x9c, 0x31, 0x6a, 0x2f, 0x4d, 0x8e, 0x00, 0x11);

/* ------------------------------------------------------------------ */
/* state                                                               */
/* ------------------------------------------------------------------ */

#define OTRACE_QUEUE_SIZE 16384

typedef struct _OTRACE_QUEUE {
    KSPIN_LOCK Lock;
    OTRACE_FLOW Items[OTRACE_QUEUE_SIZE];
    ULONG Head;
    ULONG Tail;
    ULONG Count;
    ULONG Drops;
} OTRACE_QUEUE;

static PDEVICE_OBJECT g_DeviceObject = NULL;
static HANDLE g_EngineHandle = NULL;
static HANDLE g_RedirectHandle = NULL;
static UINT32 g_Mode = OTRACE_MODE_OBSERVE;
static volatile LONG g_FlowCounter = 0;
static OTRACE_QUEUE g_Queue;

/* ---- redirect state (M2) ---- */
static OTRACE_REDIRECT_CONFIG g_Redirect; /* all-zero == disabled */
static UINT64 g_RedirectFilterIds[OTRACE_MAX_REDIRECT_PORTS * 2];
static ULONG g_RedirectFilterCount = 0;
static volatile LONG g_RedirectOps = 0;
static volatile LONG g_RedirectApplied = 0;
static volatile LONG g_RedirectFailed = 0;
static volatile LONG g_RedirectLastStatus = 0;
static volatile LONG g_RedirectFailStage = 0;

#define OTRACE_DST_SLOTS 2048

typedef struct _OTRACE_DST_ENTRY {
    UINT8  Used;
    UINT16 Family;
    UINT16 ClientPort;
    UINT8  ClientAddr[16];
    UINT16 OrigPort;
    UINT8  OrigAddr[16];
} OTRACE_DST_ENTRY;

typedef struct _OTRACE_DST_TABLE {
    KSPIN_LOCK Lock;
    ULONG Next;
    OTRACE_DST_ENTRY Entries[OTRACE_DST_SLOTS];
} OTRACE_DST_TABLE;

static OTRACE_DST_TABLE g_DstTable;

/* ------------------------------------------------------------------ */
/* flow queue                                                          */
/* ------------------------------------------------------------------ */

static VOID OTraceQueueInit(_Out_ OTRACE_QUEUE *q)
{
    KeInitializeSpinLock(&q->Lock);
    q->Head = q->Tail = q->Count = q->Drops = 0;
}

static VOID OTraceRecordFlow(_In_ const OTRACE_FLOW *f)
{
    KIRQL old;
    KeAcquireSpinLock(&g_Queue.Lock, &old);
    if (g_Queue.Count >= OTRACE_QUEUE_SIZE) {
        g_Queue.Drops++;
    } else {
        g_Queue.Items[g_Queue.Tail] = *f;
        g_Queue.Tail = (g_Queue.Tail + 1) % OTRACE_QUEUE_SIZE;
        g_Queue.Count++;
    }
    KeReleaseSpinLock(&g_Queue.Lock, old);
}

static ULONG OTraceDequeue(_Out_writes_(max) OTRACE_FLOW *out, _In_ ULONG max)
{
    KIRQL old;
    ULONG n = 0;
    KeAcquireSpinLock(&g_Queue.Lock, &old);
    while (n < max && g_Queue.Count > 0) {
        out[n++] = g_Queue.Items[g_Queue.Head];
        g_Queue.Head = (g_Queue.Head + 1) % OTRACE_QUEUE_SIZE;
        g_Queue.Count--;
    }
    KeReleaseSpinLock(&g_Queue.Lock, old);
    return n;
}

/* ------------------------------------------------------------------ */
/* redirect: original-destination table                                */
/* ------------------------------------------------------------------ */

static BOOLEAN OTraceRedirectPort(_In_ UINT16 port)
{
    ULONG i;
    ULONG count;

    if (g_Redirect.Enabled == 0)
        return FALSE;
    count = g_Redirect.PortCount;
    if (count > OTRACE_MAX_REDIRECT_PORTS)
        count = OTRACE_MAX_REDIRECT_PORTS;
    for (i = 0; i < count; i++) {
        if (g_Redirect.Ports[i] == port)
            return TRUE;
    }
    return FALSE;
}

static VOID OTraceRecordDst(
    _In_ UINT16 family,
    _In_ const UINT8 *clientAddr, _In_ ULONG clientAddrLen, _In_ UINT16 clientPort,
    _In_ const UINT8 *origAddr, _In_ ULONG origAddrLen, _In_ UINT16 origPort)
{
    KIRQL old;
    OTRACE_DST_ENTRY *e;

    KeAcquireSpinLock(&g_DstTable.Lock, &old);
    e = &g_DstTable.Entries[g_DstTable.Next % OTRACE_DST_SLOTS];
    g_DstTable.Next++;
    RtlZeroMemory(e, sizeof(*e));
    e->Family = family;
    e->ClientPort = clientPort;
    if (clientAddrLen > sizeof(e->ClientAddr))
        clientAddrLen = sizeof(e->ClientAddr);
    RtlCopyMemory(e->ClientAddr, clientAddr, clientAddrLen);
    e->OrigPort = origPort;
    if (origAddrLen > sizeof(e->OrigAddr))
        origAddrLen = sizeof(e->OrigAddr);
    RtlCopyMemory(e->OrigAddr, origAddr, origAddrLen);
    e->Used = 1;
    KeReleaseSpinLock(&g_DstTable.Lock, old);
}

static BOOLEAN OTraceLookupDst(_Inout_ POTRACE_DST_QUERY q)
{
    KIRQL old;
    ULONG i;
    BOOLEAN found = FALSE;

    KeAcquireSpinLock(&g_DstTable.Lock, &old);
    for (i = 0; i < OTRACE_DST_SLOTS; i++) {
        OTRACE_DST_ENTRY *e = &g_DstTable.Entries[i];
        if (!e->Used)
            continue;
        if (e->Family != q->Family || e->ClientPort != q->ClientPort)
            continue;
        /*
         * Match on the client's source port only. After redirection the engine
         * sees the connection arriving from loopback, so the client address no
         * longer matches what was recorded here; the source port is preserved.
         */
        q->OrigPort = e->OrigPort;
        RtlCopyMemory(q->OrigAddr, e->OrigAddr, sizeof(q->OrigAddr));
        q->Found = 1;
        found = TRUE;
        break;
    }
    KeReleaseSpinLock(&g_DstTable.Lock, old);
    return found;
}

/* ------------------------------------------------------------------ */
/* classify                                                            */
/* ------------------------------------------------------------------ */

/* Both connect and recv-accept publish the same shape of record. */
static VOID OTracePublish(
    _In_ UINT16 family,
    _In_ UINT8 protocol,
    _In_ UINT8 direction,
    _In_ UINT32 processId,
    _In_ const UINT8 *localAddr,
    _In_ ULONG localAddrLen,
    _In_ UINT16 localPort,
    _In_ const UINT8 *remoteAddr,
    _In_ ULONG remoteAddrLen,
    _In_ UINT16 remotePort)
{
    OTRACE_FLOW f;

    if (g_Mode != OTRACE_MODE_OBSERVE && g_Mode != OTRACE_MODE_REDIRECT)
        return;

    RtlZeroMemory(&f, sizeof(f));
    f.Id = (UINT64)InterlockedIncrement(&g_FlowCounter);
    f.Timestamp = (UINT64)KeQueryInterruptTime();
    f.ProcessId = processId;
    f.Family = family;
    f.Protocol = protocol;
    f.Direction = direction;
    f.LocalPort = localPort;
    f.RemotePort = remotePort;
    if (localAddrLen > sizeof(f.LocalAddr))
        localAddrLen = sizeof(f.LocalAddr);
    if (remoteAddrLen > sizeof(f.RemoteAddr))
        remoteAddrLen = sizeof(f.RemoteAddr);
    RtlCopyMemory(f.LocalAddr, localAddr, localAddrLen);
    RtlCopyMemory(f.RemoteAddr, remoteAddr, remoteAddrLen);

    OTraceRecordFlow(&f);
}

static UINT16 OTraceHtons(_In_ UINT16 v)
{
    return (UINT16)((v << 8) | (v >> 8));
}

/*
 * Point the redirected connection at our own listener on loopback. Using a
 * dedicated port the engine owns avoids fighting whatever already holds the
 * original port (an IIS/Apache on 443, for example).
 */
static VOID OTraceSetRedirectTarget(
    _Inout_ FWPS_CONNECT_REQUEST0 *req,
    _In_ UINT16 family,
    _In_ UINT16 port)
{
    if (port == 0)
        return;

    if (family == OTRACE_AF_INET6) {
        SOCKADDR_IN6 *dst = (SOCKADDR_IN6 *)&req->remoteAddressAndPort;
        RtlZeroMemory(&req->remoteAddressAndPort, sizeof(req->remoteAddressAndPort));
        dst->sin6_family = AF_INET6;
        dst->sin6_port = OTraceHtons(port);
        dst->sin6_addr.u.Byte[15] = 1; /* ::1 */
    } else {
        SOCKADDR_IN *dst = (SOCKADDR_IN *)&req->remoteAddressAndPort;
        RtlZeroMemory(&req->remoteAddressAndPort, sizeof(req->remoteAddressAndPort));
        dst->sin_family = AF_INET;
        dst->sin_port = OTraceHtons(port);
        dst->sin_addr.S_un.S_addr = 0x0100007F; /* 127.0.0.1, network order */
    }
}

/*
 * Runs only from the redirect callouts, at the ALE_CONNECT_REDIRECT layers.
 * Those are "change" layers: a callout that does not want to change anything
 * returns FWP_ACTION_CONTINUE. When we do redirect we set FWP_ACTION_PERMIT and
 * clear the write right, mirroring the documented sequence.
 */
static VOID OTraceRedirectFlow(
    _In_opt_ const void *classifyContext,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT32 pid,
    _In_ UINT16 family,
    _In_ const UINT8 *clientAddr, _In_ ULONG clientAddrLen, _In_ UINT16 clientPort,
    _In_ const UINT8 *origAddr, _In_ ULONG origAddrLen, _In_ UINT16 origPort,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UINT64 classifyHandle = 0;
    PVOID writable = NULL;
    FWPS_CONNECT_REQUEST0 *req;
    NTSTATUS status;

    /* Another callout already decided; leave its verdict alone. */
    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0)
        return;

    /* Not for us: never our own traffic, wrong port, or not the target process. */
    if (pid == 0 || pid == g_Redirect.TargetPID || !OTraceRedirectPort(origPort) ||
        (g_Redirect.FilterPID != 0 && pid != g_Redirect.FilterPID)) {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
        return;
    }

    InterlockedIncrement(&g_RedirectOps);
    OTraceRecordDst(family, clientAddr, clientAddrLen, clientPort,
                    origAddr, origAddrLen, origPort);

    status = FwpsAcquireClassifyHandle0((void *)classifyContext, 0, &classifyHandle);
    if (NT_SUCCESS(status)) {
        status = FwpsAcquireWritableLayerDataPointer0(classifyHandle, filter->filterId, 0,
                                                      &writable, classifyOut);
        if (NT_SUCCESS(status) && writable != NULL) {
            req = (FWPS_CONNECT_REQUEST0 *)writable;
            req->localRedirectTargetPID = g_Redirect.TargetPID;
            if (g_RedirectHandle != NULL)
                req->localRedirectHandle = g_RedirectHandle;
            OTraceSetRedirectTarget(req, family, g_Redirect.LocalPort);

            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
            FwpsApplyModifiedLayerData0(classifyHandle, writable,
                                        FWPS_CLASSIFY_FLAG_REAUTHORIZE_IF_MODIFIED_BY_OTHERS);
            InterlockedIncrement(&g_RedirectApplied);
        } else {
            InterlockedIncrement(&g_RedirectFailed);
            InterlockedExchange(&g_RedirectLastStatus, (LONG)status);
            InterlockedExchange(&g_RedirectFailStage, 2);
            /* Let the connection proceed unmodified rather than break it. */
            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
        FwpsReleaseClassifyHandle0(classifyHandle);
    } else {
        InterlockedIncrement(&g_RedirectFailed);
        InterlockedExchange(&g_RedirectLastStatus, (LONG)status);
        InterlockedExchange(&g_RedirectFailStage, 1);
        classifyOut->actionType = FWP_ACTION_PERMIT;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

static VOID OTraceClassifyV4(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _In_ BOOLEAN connectLayer,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UINT32 pid = 0;
    UINT32 local = 0, remote = 0;
    UINT16 localPort = 0, remotePort = 0;
    UINT8 proto;
    UINT8 lb[4], rb[4];

    if (inMeta != NULL && FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID))
        pid = (UINT32)inMeta->processId;

    if (connectLayer) {
        local = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS].value.uint32;
        remote = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
        localPort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
        remotePort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
        proto = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;
    } else {
        local = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS].value.uint32;
        remote = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS].value.uint32;
        localPort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT].value.uint16;
        remotePort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT].value.uint16;
        proto = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL].value.uint8;
    }

    /*
     * WFP stores an IPv4 address as a UINT32 whose numeric value IS the dotted
     * quad in network order (127.0.0.1 == 0x7F000001), so take the high byte
     * first. Extracting low-first silently yields the reversed address.
     */
    lb[0] = (UINT8)((local >> 24) & 0xff); lb[1] = (UINT8)((local >> 16) & 0xff);
    lb[2] = (UINT8)((local >> 8) & 0xff);  lb[3] = (UINT8)(local & 0xff);
    rb[0] = (UINT8)((remote >> 24) & 0xff); rb[1] = (UINT8)((remote >> 16) & 0xff);
    rb[2] = (UINT8)((remote >> 8) & 0xff);  rb[3] = (UINT8)(remote & 0xff);

    OTracePublish(OTRACE_AF_INET, proto, connectLayer ? OTRACE_OUTBOUND : OTRACE_INBOUND,
                  pid, lb, 4, localPort, rb, 4, remotePort);

    classifyOut->actionType = FWP_ACTION_CONTINUE;
    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0)
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

static VOID OTraceClassifyV6(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _In_ BOOLEAN connectLayer,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UINT32 pid = 0;
    FWP_BYTE_ARRAY16 *local = NULL, *remote = NULL;
    UINT16 localPort = 0, remotePort = 0;
    UINT8 proto;

    if (inMeta != NULL && FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID))
        pid = (UINT32)inMeta->processId;

    if (connectLayer) {
        local = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS].value.byteArray16;
        remote = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
        localPort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT].value.uint16;
        remotePort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;
        proto = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value.uint8;
    } else {
        local = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_ADDRESS].value.byteArray16;
        remote = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
        localPort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT].value.uint16;
        remotePort = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT].value.uint16;
        proto = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_PROTOCOL].value.uint8;
    }

    if (local == NULL || remote == NULL) {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
        return;
    }

    OTracePublish(OTRACE_AF_INET6, proto, connectLayer ? OTRACE_OUTBOUND : OTRACE_INBOUND,
                  pid, local->byteArray16, 16, localPort, remote->byteArray16, 16, remotePort);

    classifyOut->actionType = FWP_ACTION_CONTINUE;
    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0)
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

/* --- callout entry points --- */

static VOID NTAPI OTraceClassifyConnectV4(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _Inout_opt_ void *layerData,
    _In_opt_ const void *context,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UNREFERENCED_PARAMETER(layerData); UNREFERENCED_PARAMETER(flowContext);
    OTraceClassifyV4(inFixed, inMeta, TRUE, classifyOut);
}

static VOID NTAPI OTraceClassifyConnectV6(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _Inout_opt_ void *layerData,
    _In_opt_ const void *context,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UNREFERENCED_PARAMETER(layerData); UNREFERENCED_PARAMETER(flowContext);
    OTraceClassifyV6(inFixed, inMeta, TRUE, classifyOut);
}

static VOID NTAPI OTraceClassifyAcceptV4(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _Inout_opt_ void *layerData,
    _In_opt_ const void *context,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UNREFERENCED_PARAMETER(layerData); UNREFERENCED_PARAMETER(flowContext);
    OTraceClassifyV4(inFixed, inMeta, FALSE, classifyOut);
}

static VOID NTAPI OTraceClassifyAcceptV6(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _Inout_opt_ void *layerData,
    _In_opt_ const void *context,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UNREFERENCED_PARAMETER(layerData); UNREFERENCED_PARAMETER(flowContext);
    OTraceClassifyV6(inFixed, inMeta, FALSE, classifyOut);
}

/*
 * Connect redirection runs at the dedicated ALE_CONNECT_REDIRECT layers.
 * ALE_AUTH_CONNECT is an authorization layer and does not hand the callout a
 * writable classify context, so FwpsAcquireClassifyHandle0 fails there with
 * STATUS_FWP_NULL_POINTER. These callouts never publish, so each flow is still
 * reported exactly once by the observing callout.
 */
static VOID NTAPI OTraceRedirectV4(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _Inout_opt_ void *layerData,
    _In_opt_ const void *classifyContext,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UINT32 pid = 0, local, remote;
    UINT16 localPort, remotePort;
    UINT8 proto, lb[4], rb[4];

    UNREFERENCED_PARAMETER(layerData); UNREFERENCED_PARAMETER(flowContext);

    if (inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_FLAGS].value.uint32 &
        FWP_CONDITION_FLAG_IS_REAUTHORIZE) {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    proto = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_PROTOCOL].value.uint8;
    if (proto != 6) { /* TCP only */
        classifyOut->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    if (inMeta != NULL && FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID))
        pid = (UINT32)inMeta->processId;

    local = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_ADDRESS].value.uint32;
    remote = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    localPort = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_PORT].value.uint16;
    remotePort = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.uint16;

    lb[0] = (UINT8)((local >> 24) & 0xff); lb[1] = (UINT8)((local >> 16) & 0xff);
    lb[2] = (UINT8)((local >> 8) & 0xff);  lb[3] = (UINT8)(local & 0xff);
    rb[0] = (UINT8)((remote >> 24) & 0xff); rb[1] = (UINT8)((remote >> 16) & 0xff);
    rb[2] = (UINT8)((remote >> 8) & 0xff);  rb[3] = (UINT8)(remote & 0xff);

    OTraceRedirectFlow(classifyContext, filter, pid, OTRACE_AF_INET,
                       lb, 4, localPort, rb, 4, remotePort, classifyOut);
}

static VOID NTAPI OTraceRedirectV6(
    _In_ const FWPS_INCOMING_VALUES0 *inFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
    _Inout_opt_ void *layerData,
    _In_opt_ const void *classifyContext,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    UINT32 pid = 0;
    UINT16 localPort, remotePort;
    UINT8 proto;
    FWP_BYTE_ARRAY16 *local = NULL, *remote = NULL;

    UNREFERENCED_PARAMETER(layerData); UNREFERENCED_PARAMETER(flowContext);

    if (inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_FLAGS].value.uint32 &
        FWP_CONDITION_FLAG_IS_REAUTHORIZE) {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    proto = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_PROTOCOL].value.uint8;
    if (proto != 6) {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    if (inMeta != NULL && FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID))
        pid = (UINT32)inMeta->processId;

    local = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_ADDRESS].value.byteArray16;
    remote = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
    localPort = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_PORT].value.uint16;
    remotePort = inFixed->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.uint16;

    if (local == NULL || remote == NULL) {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
        return;
    }

    OTraceRedirectFlow(classifyContext, filter, pid, OTRACE_AF_INET6,
                       local->byteArray16, 16, localPort, remote->byteArray16, 16, remotePort,
                       classifyOut);
}

static NTSTATUS NTAPI OTraceNotify(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    _In_ const GUID *filterKey,
    _Inout_ FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(notifyType); UNREFERENCED_PARAMETER(filterKey); UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* WFP registration                                                    */
/* ------------------------------------------------------------------ */

static NTSTATUS OTraceAddCallout(
    _In_ const GUID *key,
    _In_ FWPS_CALLOUT_CLASSIFY_FN1 classify,
    _Out_ UINT32 *calloutId)
{
    FWPS_CALLOUT1 c;

    RtlZeroMemory(&c, sizeof(c));
    c.calloutKey = *key;
    c.flags = 0;
    c.classifyFn = classify;
    c.notifyFn = OTraceNotify;
    return FwpsCalloutRegister1(g_DeviceObject, &c, calloutId);
}

/*
 * FwpsCalloutRegister1 only binds a callout key to this driver's classify
 * function. The callout must ALSO be added to the filter engine as an object
 * (FwpmCalloutAdd0), otherwise any filter that references it fails with
 * FWP_E_CALLOUT_NOT_FOUND (0x80320001) and DriverEntry fails.
 */
static NTSTATUS OTraceAddCalloutObject(
    _In_ const GUID *calloutKey,
    _In_ const GUID *layerKey,
    _In_ PCWSTR name)
{
    FWPM_CALLOUT0 callout;
    UINT32 calloutId = 0;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = *calloutKey;
    callout.displayData.name = (PWSTR)name;
    callout.flags = 0;
    callout.providerKey = (GUID *)&OTRACE_PROVIDER;
    callout.applicableLayer = *layerKey;
    return FwpmCalloutAdd0(g_EngineHandle, &callout, NULL, &calloutId);
}

static NTSTATUS OTraceAddFilter(
    _In_ const GUID *layerKey,
    _In_ const GUID *calloutKey,
    _In_ PCWSTR name,
    _In_ FWP_ACTION_TYPE action)
{
    FWPM_FILTER0 filter;
    UINT64 filterId = 0;

    RtlZeroMemory(&filter, sizeof(filter));
    filter.layerKey = *layerKey;
    filter.displayData.name = (PWSTR)name;
    filter.action.type = action;
    filter.action.calloutKey = *calloutKey;
    filter.providerKey = (GUID *)&OTRACE_PROVIDER;
    filter.subLayerKey = OTRACE_SUBLAYER;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = 0; /* match all traffic */
    filter.filterCondition = NULL;
    return FwpmFilterAdd0(g_EngineHandle, &filter, NULL, &filterId);
}

/* ---- redirect filters (added only while redirect is enabled) ---- */

static VOID OTraceRedirectFiltersClear(VOID)
{
    ULONG i;
    for (i = 0; i < g_RedirectFilterCount; i++) {
        if (g_RedirectFilterIds[i] != 0)
            FwpmFilterDeleteById0(g_EngineHandle, g_RedirectFilterIds[i]);
    }
    g_RedirectFilterCount = 0;
}

static NTSTATUS OTraceRedirectFilterAdd(
    _In_ const GUID *layerKey,
    _In_ const GUID *calloutKey,
    _In_ UINT16 port)
{
    FWPM_FILTER0 filter;
    FWPM_FILTER_CONDITION0 cond;
    UINT64 id = 0;
    NTSTATUS status;

    RtlZeroMemory(&filter, sizeof(filter));
    RtlZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_UINT16;
    cond.conditionValue.uint16 = port;

    filter.layerKey = *layerKey;
    filter.displayData.name = L"OTrace redirect";
    filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    filter.action.calloutKey = *calloutKey;
    filter.providerKey = (GUID *)&OTRACE_PROVIDER;
    filter.subLayerKey = OTRACE_SUBLAYER;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = 1;
    filter.filterCondition = &cond;

    status = FwpmFilterAdd0(g_EngineHandle, &filter, NULL, &id);
    if (NT_SUCCESS(status) && g_RedirectFilterCount < ARRAYSIZE(g_RedirectFilterIds))
        g_RedirectFilterIds[g_RedirectFilterCount++] = id;
    return status;
}

/* Add or remove the terminating redirect filters as one transaction. */
static NTSTATUS OTraceRedirectApply(_In_ BOOLEAN enable)
{
    ULONG i, count;
    NTSTATUS status;

    status = FwpmTransactionBegin0(g_EngineHandle, 0);
    if (!NT_SUCCESS(status))
        return status;

    OTraceRedirectFiltersClear();

    if (enable) {
        count = g_Redirect.PortCount;
        if (count > OTRACE_MAX_REDIRECT_PORTS)
            count = OTRACE_MAX_REDIRECT_PORTS;
        for (i = 0; i < count; i++) {
            status = OTraceRedirectFilterAdd(&FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
                                             &OTRACE_CALLOUT_REDIRECT_V4, g_Redirect.Ports[i]);
            if (!NT_SUCCESS(status))
                goto abort;
            status = OTraceRedirectFilterAdd(&FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
                                             &OTRACE_CALLOUT_REDIRECT_V6, g_Redirect.Ports[i]);
            if (!NT_SUCCESS(status))
                goto abort;
        }
    }

    return FwpmTransactionCommit0(g_EngineHandle);

abort:
    FwpmTransactionAbort0(g_EngineHandle);
    return status;
}

static NTSTATUS OTraceRegisterWfp(_In_ PDEVICE_OBJECT deviceObject)
{
    FWPM_SESSION0 session;
    FWPM_PROVIDER0 provider;
    FWPM_SUBLAYER0 sublayer;
    UINT32 id = 0;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(deviceObject);

    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC; /* remove filters when we unload */

    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_EngineHandle);
    if (!NT_SUCCESS(status))
        return status;

    /*
     * Best-effort clear of callout-function registrations left behind by an
     * earlier DriverEntry that failed. A failed DriverEntry does not get
     * DriverUnload, so that state survives until reboot. Ignore errors.
     */
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_CONNECT_V4);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_CONNECT_V6);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_ACCEPT_V4);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_ACCEPT_V6);

    /* Bind each callout key to this driver's classify function. */
    status = OTraceAddCallout(&OTRACE_CALLOUT_CONNECT_V4, OTraceClassifyConnectV4, &id);
    if (!NT_SUCCESS(status)) goto fail;
    status = OTraceAddCallout(&OTRACE_CALLOUT_CONNECT_V6, OTraceClassifyConnectV6, &id);
    if (!NT_SUCCESS(status)) goto fail;
    status = OTraceAddCallout(&OTRACE_CALLOUT_ACCEPT_V4, OTraceClassifyAcceptV4, &id);
    if (!NT_SUCCESS(status)) goto fail;
    status = OTraceAddCallout(&OTRACE_CALLOUT_ACCEPT_V6, OTraceClassifyAcceptV6, &id);
    if (!NT_SUCCESS(status)) goto fail;
    status = OTraceAddCallout(&OTRACE_CALLOUT_REDIRECT_V4, OTraceRedirectV4, &id);
    if (!NT_SUCCESS(status)) goto fail;
    status = OTraceAddCallout(&OTRACE_CALLOUT_REDIRECT_V6, OTraceRedirectV6, &id);
    if (!NT_SUCCESS(status)) goto fail;

    status = FwpmTransactionBegin0(g_EngineHandle, 0);
    if (!NT_SUCCESS(status))
        goto fail;

    /* Remove engine objects left over from an aborted run (ignore NOT_FOUND). */
    FwpmSubLayerDeleteByKey0(g_EngineHandle, &OTRACE_SUBLAYER);
    FwpmProviderDeleteByKey0(g_EngineHandle, &OTRACE_PROVIDER);

    /* A provider must exist before any object may reference it. */
    RtlZeroMemory(&provider, sizeof(provider));
    provider.providerKey = OTRACE_PROVIDER;
    provider.displayData.name = L"OpenTrace";
    provider.displayData.description = L"OpenTrace capture provider";
    status = FwpmProviderAdd0(g_EngineHandle, &provider, NULL);
    if (!NT_SUCCESS(status))
        goto abort;

    RtlZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = OTRACE_SUBLAYER;
    sublayer.displayData.name = L"OTrace Sublayer";
    sublayer.displayData.description = L"OpenTrace capture sublayer";
    sublayer.weight = 0x100;
    status = FwpmSubLayerAdd0(g_EngineHandle, &sublayer, NULL);
    if (!NT_SUCCESS(status))
        goto abort;

    /* Add the callout objects so the filters below can reference them. */
    status = OTraceAddCalloutObject(&OTRACE_CALLOUT_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"OTrace connect v4");
    if (!NT_SUCCESS(status)) goto abort;
    status = OTraceAddCalloutObject(&OTRACE_CALLOUT_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"OTrace connect v6");
    if (!NT_SUCCESS(status)) goto abort;
    status = OTraceAddCalloutObject(&OTRACE_CALLOUT_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, L"OTrace accept v4");
    if (!NT_SUCCESS(status)) goto abort;
    status = OTraceAddCalloutObject(&OTRACE_CALLOUT_ACCEPT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, L"OTrace accept v6");
    if (!NT_SUCCESS(status)) goto abort;

    /* Callout objects for redirect, at the redirect layers; filters added on demand. */
    status = OTraceAddCalloutObject(&OTRACE_CALLOUT_REDIRECT_V4, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, L"OTrace redirect v4");
    if (!NT_SUCCESS(status)) goto abort;
    status = OTraceAddCalloutObject(&OTRACE_CALLOUT_REDIRECT_V6, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6, L"OTrace redirect v6");
    if (!NT_SUCCESS(status)) goto abort;

    /*
     * Observation filters stay non-terminating so they can never affect
     * traffic. Redirection needs a terminating callout, so those filters are
     * separate and only exist while redirect is enabled.
     */
    status = OTraceAddFilter(&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &OTRACE_CALLOUT_CONNECT_V4, L"OTrace connect v4", FWP_ACTION_CALLOUT_INSPECTION);
    if (!NT_SUCCESS(status)) goto abort;
    status = OTraceAddFilter(&FWPM_LAYER_ALE_AUTH_CONNECT_V6, &OTRACE_CALLOUT_CONNECT_V6, L"OTrace connect v6", FWP_ACTION_CALLOUT_INSPECTION);
    if (!NT_SUCCESS(status)) goto abort;
    status = OTraceAddFilter(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &OTRACE_CALLOUT_ACCEPT_V4, L"OTrace accept v4", FWP_ACTION_CALLOUT_INSPECTION);
    if (!NT_SUCCESS(status)) goto abort;
    status = OTraceAddFilter(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, &OTRACE_CALLOUT_ACCEPT_V6, L"OTrace accept v6", FWP_ACTION_CALLOUT_INSPECTION);
    if (!NT_SUCCESS(status)) goto abort;

    status = FwpmTransactionCommit0(g_EngineHandle);
    if (NT_SUCCESS(status)) {
        /* Needed for connect redirection to be honoured on modern Windows. */
        if (!NT_SUCCESS(FwpsRedirectHandleCreate0(&OTRACE_PROVIDER, 0, &g_RedirectHandle)))
            g_RedirectHandle = NULL;
    }
    return status;

abort:
    FwpmTransactionAbort0(g_EngineHandle);
fail:
    return status;
}

static VOID OTraceUnregisterWfp(VOID)
{
    if (g_EngineHandle == NULL)
        return;
    /* DYNAMIC session removes the provider, sublayer and filters on close. */
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_CONNECT_V4);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_CONNECT_V6);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_ACCEPT_V4);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_ACCEPT_V6);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_REDIRECT_V4);
    FwpsCalloutUnregisterByKey0(&OTRACE_CALLOUT_REDIRECT_V6);
    g_RedirectFilterCount = 0;
    RtlZeroMemory(&g_Redirect, sizeof(g_Redirect));
    if (g_RedirectHandle != NULL) {
        FwpsRedirectHandleDestroy0(g_RedirectHandle);
        g_RedirectHandle = NULL;
    }
    FwpmEngineClose0(g_EngineHandle);
    g_EngineHandle = NULL;
}

/* ------------------------------------------------------------------ */
/* IRP dispatch                                                        */
/* ------------------------------------------------------------------ */

static NTSTATUS OTraceCreateClose(_In_ PDEVICE_OBJECT dev, _Inout_ PIRP irp)
{
    UNREFERENCED_PARAMETER(dev);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/*
 * The engine closed the device, most likely because it exited or was killed.
 * Stop redirecting immediately: otherwise the filters stay armed and every new
 * connection to an intercepted port is sent to a listener that no longer exists,
 * which takes the machine's networking down until the driver is unloaded.
 */
static NTSTATUS OTraceCleanup(_In_ PDEVICE_OBJECT dev, _Inout_ PIRP irp)
{
    UNREFERENCED_PARAMETER(dev);

    if (g_EngineHandle != NULL && g_Redirect.Enabled) {
        NTSTATUS status = OTraceRedirectApply(FALSE);
        RtlZeroMemory(&g_Redirect, sizeof(g_Redirect));
        g_Mode = OTRACE_MODE_OBSERVE;
        UNREFERENCED_PARAMETER(status);
    }

    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS OTraceDeviceControl(_In_ PDEVICE_OBJECT dev, _Inout_ PIRP irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG outLen = 0;
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;
    ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outMax = sp->Parameters.DeviceIoControl.OutputBufferLength;

    UNREFERENCED_PARAMETER(dev);

    switch (sp->Parameters.DeviceIoControl.IoControlCode) {
    case OTRACE_IOCTL_GET_INFO: {
        POTRACE_INFO info;
        if (outMax < sizeof(OTRACE_INFO)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        info = (POTRACE_INFO)buffer;
        info->DriverVersion = OTRACE_DRIVER_VERSION;
        info->Mode = g_Mode;
        info->FlowCount = (UINT32)InterlockedCompareExchange(&g_FlowCounter, 0, 0);
        info->QueueDrops = g_Queue.Drops;
        info->RedirectPorts = g_Redirect.PortCount;
        info->RedirectOps = (UINT32)InterlockedCompareExchange(&g_RedirectOps, 0, 0);
        info->RedirectApplied = (UINT32)InterlockedCompareExchange(&g_RedirectApplied, 0, 0);
        info->RedirectFailed = (UINT32)InterlockedCompareExchange(&g_RedirectFailed, 0, 0);
        info->RedirectLastStatus = (UINT32)InterlockedCompareExchange(&g_RedirectLastStatus, 0, 0);
        info->RedirectFailStage = (UINT32)InterlockedCompareExchange(&g_RedirectFailStage, 0, 0);
        outLen = sizeof(OTRACE_INFO);
        status = STATUS_SUCCESS;
        break;
    }
    case OTRACE_IOCTL_GET_FLOW: {
        ULONG max = outMax / sizeof(OTRACE_FLOW);
        if (max == 0) { status = STATUS_BUFFER_TOO_SMALL; break; }
        outLen = OTraceDequeue((POTRACE_FLOW)buffer, max) * sizeof(OTRACE_FLOW);
        status = STATUS_SUCCESS;
        break;
    }
    case OTRACE_IOCTL_SET_MODE: {
        if (inLen < sizeof(UINT32)) { status = STATUS_INVALID_PARAMETER; break; }
        g_Mode = *(UINT32 *)buffer;
        status = STATUS_SUCCESS;
        break;
    }
    case OTRACE_IOCTL_SET_REDIRECT: {
        POTRACE_REDIRECT_CONFIG cfg;
        if (inLen < sizeof(OTRACE_REDIRECT_CONFIG)) { status = STATUS_INVALID_PARAMETER; break; }
        cfg = (POTRACE_REDIRECT_CONFIG)buffer;
        if (cfg->PortCount > OTRACE_MAX_REDIRECT_PORTS)
            cfg->PortCount = OTRACE_MAX_REDIRECT_PORTS;
        if (cfg->Enabled) {
            g_Redirect = *cfg;
            if (g_Redirect.PortCount == 0) {
                g_Redirect.Ports[0] = 443;
                g_Redirect.PortCount = 1;
            }
            status = OTraceRedirectApply(TRUE);
            g_Mode = NT_SUCCESS(status) ? OTRACE_MODE_REDIRECT : OTRACE_MODE_OBSERVE;
        } else {
            status = OTraceRedirectApply(FALSE);
            RtlZeroMemory(&g_Redirect, sizeof(g_Redirect));
            g_Mode = OTRACE_MODE_OBSERVE;
        }
        break;
    }
    case OTRACE_IOCTL_GET_ORIGINAL_DST: {
        POTRACE_DST_QUERY q;
        if (inLen < sizeof(OTRACE_DST_QUERY) || outMax < sizeof(OTRACE_DST_QUERY)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        q = (POTRACE_DST_QUERY)buffer;
        q->Found = 0;
        OTraceLookupDst(q);
        outLen = sizeof(OTRACE_DST_QUERY);
        status = STATUS_SUCCESS;
        break;
    }
    default:
        break;
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = outLen;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */
/* ------------------------------------------------------------------ */

static VOID OTraceUnload(_In_ PDRIVER_OBJECT driverObject)
{
    UNICODE_STRING symlink;

    UNREFERENCED_PARAMETER(driverObject);

    OTraceUnregisterWfp();

    RtlInitUnicodeString(&symlink, OTRACE_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symlink);
    if (g_DeviceObject != NULL)
        IoDeleteDevice(g_DeviceObject);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driverObject, _In_ PUNICODE_STRING registryPath)
{
    UNICODE_STRING devName, symlink;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(registryPath);

    OTraceQueueInit(&g_Queue);
    RtlZeroMemory(&g_Redirect, sizeof(g_Redirect));
    RtlZeroMemory(&g_DstTable, sizeof(g_DstTable));
    KeInitializeSpinLock(&g_DstTable.Lock);

    RtlInitUnicodeString(&devName, OTRACE_DEVICE_NAME);
    status = IoCreateDevice(driverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(status))
        return status;

    g_DeviceObject->Flags |= DO_BUFFERED_IO;

    RtlInitUnicodeString(&symlink, OTRACE_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&symlink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }

    driverObject->MajorFunction[IRP_MJ_CREATE] = OTraceCreateClose;
    driverObject->MajorFunction[IRP_MJ_CLOSE] = OTraceCreateClose;
    driverObject->MajorFunction[IRP_MJ_CLEANUP] = OTraceCleanup;
    driverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = OTraceDeviceControl;
    driverObject->DriverUnload = OTraceUnload;

    status = OTraceRegisterWfp(g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        /* A failed DriverEntry does not get DriverUnload, so clean up here. */
        OTraceUnregisterWfp();
        IoDeleteSymbolicLink(&symlink);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}
