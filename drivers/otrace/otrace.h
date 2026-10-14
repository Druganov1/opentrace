/*
 * otrace.h - OpenTrace WFP capture driver interface.
 *
 * Shared between the kernel driver (otrace.sys) and the user-mode engine
 * (otraced). These are OUR names throughout; nothing here derives from
 * HTTP Debugger Pro or the NetFilter SDK.
 *
 * Device : \Device\OTrace  (user: \\.\OTrace)
 * Service: otracedrv
 * Driver : otrace.sys
 */
#ifndef OTRACE_H
#define OTRACE_H

#define OTRACE_DEVICE_NAME   L"\\Device\\OTrace"
#define OTRACE_SYMLINK_NAME  L"\\DosDevices\\OTrace"
#define OTRACE_WIN32_NAME    "\\\\.\\OTrace"

#define OTRACE_POOL_TAG      'rctO'   /* 'OTcr' little-endian */

/* Driver version reported over IOCTL_GET_INFO. */
#define OTRACE_DRIVER_VERSION 0x00010000  /* 1.0 */

/* Address families as used on the wire. */
#define OTRACE_AF_INET   2
#define OTRACE_AF_INET6  23

/* IP protocol numbers. */
#define OTRACE_IPPROTO_TCP 6
#define OTRACE_IPPROTO_UDP 17

/* Direction. */
#define OTRACE_INBOUND  0
#define OTRACE_OUTBOUND 1

/* Capture mode set with IOCTL_SET_MODE. */
#define OTRACE_MODE_OBSERVE 0  /* enumerate flows only (M1)                  */
#define OTRACE_MODE_REDIRECT 1 /* redirect flows to the user-mode engine (M2) */

#pragma pack(push, 1)

typedef struct _OTRACE_FLOW {
    UINT64 Id;             /* monotonic flow id                       */
    UINT64 Timestamp;      /* KeQueryInterruptTime, 100ns units      */
    UINT32 ProcessId;      /* owning process                          */
    UINT16 Family;         /* OTRACE_AF_INET / OTRACE_AF_INET6        */
    UINT8  Protocol;       /* OTRACE_IPPROTO_TCP / UDP                */
    UINT8  Direction;      /* OTRACE_INBOUND / OTRACE_OUTBOUND        */
    UINT16 LocalPort;      /* host order                               */
    UINT16 RemotePort;     /* host order                               */
    UINT8  LocalAddr[16];  /* 4 or 16 bytes used                       */
    UINT8  RemoteAddr[16];
} OTRACE_FLOW, *POTRACE_FLOW;

typedef struct _OTRACE_INFO {
    UINT32 DriverVersion;
    UINT32 Mode;           /* OTRACE_MODE_*                            */
    UINT32 FlowCount;      /* flows observed since load                */
    UINT32 QueueDrops;     /* records lost to a full queue             */
    UINT32 RedirectPorts;  /* ports currently intercepted              */
    UINT32 RedirectOps;    /* eligible connect events seen             */
    UINT32 RedirectApplied; /* redirects actually applied              */
    UINT32 RedirectFailed; /* redirect attempts that failed            */
    UINT32 RedirectLastStatus; /* NTSTATUS of the last failure         */
    UINT32 RedirectFailStage;  /* 1 = acquire handle, 2 = writable data */
} OTRACE_INFO, *POTRACE_INFO;

/* Redirect configuration (M2): hand matching TCP flows to a local process. */
#define OTRACE_MAX_REDIRECT_PORTS 8

typedef struct _OTRACE_REDIRECT_CONFIG {
    UINT8  Enabled;
    UINT8  Reserved;
    UINT16 PortCount;
    UINT32 TargetPID;                          /* engine process id        */
    UINT32 FilterPID;                          /* 0 = every process        */
    UINT16 LocalPort;                          /* engine loopback listener */
    UINT16 Ports[OTRACE_MAX_REDIRECT_PORTS];   /* destination ports        */
} OTRACE_REDIRECT_CONFIG, *POTRACE_REDIRECT_CONFIG;

/*
 * Original-destination lookup. The engine accepts a redirected connection whose
 * peer is the client endpoint, then asks the driver where that client was
 * really going.
 */
typedef struct _OTRACE_DST_QUERY {
    UINT16 Family;          /* in:  OTRACE_AF_INET / OTRACE_AF_INET6    */
    UINT16 ClientPort;      /* in:  host order, client's source port    */
    UINT8  ClientAddr[16];  /* in                                       */
    UINT8  Found;           /* out                                      */
    UINT8  Reserved[3];
    UINT16 OrigPort;        /* out: host order                          */
    UINT8  OrigAddr[16];    /* out                                      */
} OTRACE_DST_QUERY, *POTRACE_DST_QUERY;

#pragma pack(pop)

/*
 * IOCTLs. METHOD_BUFFERED; user mode passes a struct of the given size.
 *   GET_INFO  -> OTRACE_INFO
 *   GET_FLOW  -> OTRACE_FLOW (repeated; zero-filled when the queue is empty)
 *   SET_MODE  -> UINT32 (OTRACE_MODE_*)
 */
#define OTRACE_IOCTL_GET_INFO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define OTRACE_IOCTL_GET_FLOW \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA)
#define OTRACE_IOCTL_SET_MODE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_WRITE_DATA)
#define OTRACE_IOCTL_SET_REDIRECT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_WRITE_DATA)
#define OTRACE_IOCTL_GET_ORIGINAL_DST \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)

#endif /* OTRACE_H */
