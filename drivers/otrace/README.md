# otrace.sys — OpenTrace WFP capture driver

The proxy-less capture component. A WFP callout driver that lets the engine see
every TCP/UDP flow on the machine, with the owning process id, no matter how the
application configures itself. This is what replaces an explicit proxy.

**Status: M1 verified, M2 working.** The driver builds, signs, loads and captures
every TCP/UDP flow (IPv4 + IPv6) from every process, with PID attribution. Connect
redirection is implemented at `ALE_CONNECT_REDIRECT_V4/V6` and verified end-to-end:
a client with no proxy configured had its HTTPS request intercepted, decrypted and
recorded, with the response body decoded, while normal traffic was unaffected.

## Names (ours, end to end)

| Thing | Value |
|---|---|
| driver file | `otrace.sys` |
| service | `otracedrv` |
| device | `\Device\OTrace` · `\\.\OTrace` |
| callouts | `OTrace connect v4/v6`, `OTrace accept v4/v6` |
| provider / sublayer | `OTrace` / `OTrace Sublayer` |
| pool tag | `'OTcr'` |

Nothing here derives from HTTP Debugger Pro or the NetFilter SDK.

## What it does (M1: observe)

Registers four callouts on a dynamic WFP session:

- `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` — outbound connects
- `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6` — inbound accepts

Each classify pulls `processId` from the metadata and the local/remote address
and port from the layer's field set, and publishes an `OTRACE_FLOW` record into a
kernel queue. User mode drains it over `IOCTL_OTRACE_GET_FLOW`.

Observation-only callouts use `FWP_ACTION_CALLOUT_INSPECTION`, so traffic is
never altered or delayed by the observer.

## What comes next (M2: redirect)

`OTRACE_MODE_REDIRECT` is reserved for the data path that makes HTTPS bodies
visible: redirect selected flows to a user-mode listener so the engine can
terminate TLS with the local root CA, then re-originate to the real server.
That is the piece that turns "sees every connection" into "sees every request".

## Build notes (what the WDK actually required)

The build needed three non-obvious adjustments, all now baked into
`otrace.vcxproj` / `build.ps1`:

- **Spectre-mitigated libs (`MSB8040`).** The WDK enables Spectre mitigation by
  default, which needs an optional VS component. `build.ps1` passes
  `/p:SpectreMitigation=false` (fine for a test-signed dev driver).
- **`NDIS_SUPPORT_NDIS6`.** `ndis.h` gates `NET_BUFFER_LIST` behind
  `#if NDIS_SUPPORT_NDIS6`, and nothing defines it — the driver must declare its
  NDIS version. `otrace.c` defines the NDIS 6.0–6.4 ladder before including
  `fwpsk.h`. Without it, `fwpsk.h` fails with a wall of phantom syntax errors.
- **`InfVerif` / `inf2cat`.** This WDK ships no `InfVerif.dll` (the target is
  stubbed) and the INF is excluded from stamping/packaging, because we install
  with `sc.exe` rather than INF/PnP, so no `.cat` is produced. `ServiceBinary`
  loading needs a signed `.sys`, not a catalog.

## Interface

`otrace.h` is the shared contract. User mode mirrors it in
`internal/driver/otrace_windows.go`:

| IOCTL | Direction | Payload |
|---|---|---|
| `OTRACE_IOCTL_GET_INFO` (`0x801`) | out | `OTRACE_INFO` |
| `OTRACE_IOCTL_GET_FLOW` (`0x802`) | out | `OTRACE_FLOW[]` (may be empty) |
| `OTRACE_IOCTL_SET_MODE` (`0x803`) | in | `UINT32` mode |

All `METHOD_BUFFERED`. The CTL_CODE values are computed identically on both
sides from `(FILE_DEVICE_UNKNOWN=0x22, function, METHOD_BUFFERED, access)`.

## Build, sign, install — needs elevation

```powershell
# 1. one-time: WDK (matches the installed 10.0.26100 SDK + VS 2022)
winget install Microsoft.WindowsWDK.10.0.26100

# 2. build (no elevation needed)
powershell -File drivers\otrace\build.ps1

# 3. test signing (elevated). Secure Boot must be OFF for testsigning.
#    Skip this block if you sign with a real EV/attestation certificate instead.
bcdedit /set testsigning on
shutdown /r /t 0            # reboot

# 4. sign (elevated)
powershell -File drivers\otrace\sign.ps1 -CreateTestCert

# 5. install + prove it (elevated). This also works *before* a reboot when test
#    mode is already active in the current boot; otherwise reboot first.
powershell -File drivers\otrace\install-and-probe.ps1

# 6. run the engine against the driver
.\otraced.exe -backend driver
```

`install-and-probe.ps1` reports whether test mode is live by reading
`HKLM\SYSTEM\CurrentControlSet\Control\SystemStartOptions` (look for
`TESTSIGNING`) — more reliable than parsing `bcdedit`, whose brace argument is
easy to mangle from PowerShell.

If you have a real certificate, use `sign.ps1 -Pfx yourcert.pfx -Password …`
instead of `-CreateTestCert` and you can leave Secure Boot on.

Uninstall: `powershell -File drivers\otrace\uninstall.ps1` (elevated), and
`bcdedit /set testsigning off` if you enabled it.

## Redirect (M2) — how HTTPS bodies become visible

Observe mode is metadata only. To see request/response bodies the engine must
terminate TLS, which means the connection has to reach userland. WFP provides
exactly this: at ALE_AUTH_CONNECT a terminating callout can set
`FWPS_CONNECT_REQUEST0.localRedirectTargetPID` to hand the connection to a local
process instead of the real server — the same mechanism `netfilter2.sys` uses.

Planned pieces:

1. **Driver** — a terminating callout set for the intercepted ports that
   (a) sets `localRedirectTargetPID` to the engine, and (b) records the original
   destination keyed by the client endpoint, exposed to userland via
   `OTRACE_IOCTL_GET_ORIGINAL_DST`.
2. **Engine** — listens on the intercepted ports, accepts the redirected
   connection, recovers the original destination through that IOCTL, and reuses
   the existing HTTP/TLS MITM pipeline (already written and tested for the proxy
   backend) against the real server.
3. **Then** bodies, WebSocket/SSE and the rule set become usable proxy-less.

Unknowns to resolve by experiment: which local address the redirect lands on
(bind scope), and whether the engine must own the privileged ports.

## Honest limits

- A WFP driver is **visible** to the OS by design: the service, the device
  object, the registered callouts (`netsh wfp show filters`) and the signing
  certificate are all enumerable by an administrator, and EDR/AV sees the load.
  That is normal and unavoidable; this driver is not hidden and does not try to
  be.
- Decryption still fails for pinned certificates and QUIC/HTTP-3. Those flows
  are reported as observed-but-not-decrypted rather than dropped.
