/* ws2_rebind.h - the mingw-world's path to the unit's DLLs: every plain winsock/coredll call
 * compiles to the house ihu_x_ thunk instead. Nothing may reference the plain names in a unit
 * build: when any object does, lld synthesizes its own IAT thunk (movw/movt pair, relocation
 * type HIGHADRB) and the head unit's loader cannot apply it - exactly the trap recorded for the
 * vendored engines. The import lib members themselves are .idata-only; the bad text is lld's,
 * and lld additionally DEFINES the plain name (which is why hand-rolled wrappers collide with
 * it). So the rename happens at the C level, like ce.h's imports_coredll.h does for ce-world.
 * TlsAlloc is deliberately absent: the unit lacks it, armglue.c provides the plain symbol.
 * NO include guard on purpose: winshim.c re-includes it after its #undef block to re-arm the
 * rebinds (winshim.h's ml_shim_* macros shadow them in between); every line here redefines
 * itself identically, which is benign. */

#define WSAStartup ihu_x_WSAStartup
#define WSACleanup ihu_x_WSACleanup
#define WSAGetLastError ihu_x_WSAGetLastError
#define WSASetLastError ihu_x_WSASetLastError
#define socket ihu_x_socket
#define closesocket ihu_x_closesocket
#define bind ihu_x_bind
#define connect ihu_x_connect
#define send ihu_x_send
#define recv ihu_x_recv
#define sendto ihu_x_sendto
#define recvfrom ihu_x_recvfrom
#define select ihu_x_select
#define ioctlsocket ihu_x_ioctlsocket
#define setsockopt ihu_x_setsockopt
#define getsockopt ihu_x_getsockopt
#define getsockname ihu_x_getsockname
#define shutdown ihu_x_shutdown
#define WSAIoctl ihu_x_WSAIoctl
#define htons ihu_x_htons
#define htonl ihu_x_htonl
#define ntohs ihu_x_ntohs
#define ntohl ihu_x_ntohl
#define inet_addr ihu_x_inet_addr

#define Sleep ihu_x_Sleep
#define GetTickCount ihu_x_GetTickCount
#define CloseHandle ihu_x_CloseHandle
#define WaitForSingleObject ihu_x_WaitForSingleObject
#define InterlockedExchange ihu_x_InterlockedExchange
#define InterlockedCompareExchange ihu_x_InterlockedCompareExchange
#define InterlockedIncrement ihu_x_InterlockedIncrement
#define SetLastError ihu_x_SetLastError
#define GetLastError ihu_x_GetLastError
#define TlsGetValue ihu_x_TlsGetValue
#define TlsSetValue ihu_x_TlsSetValue
#define InitializeCriticalSection ihu_x_InitializeCriticalSection
#define EnterCriticalSection ihu_x_EnterCriticalSection
#define LeaveCriticalSection ihu_x_LeaveCriticalSection
#define DeleteCriticalSection ihu_x_DeleteCriticalSection
#define CreateThread ihu_x_CreateThread
