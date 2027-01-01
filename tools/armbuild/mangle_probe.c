#include <winsock2.h>
#include <windows.h>
int f_probe(void)
{
    WSADATA w;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    Sleep(1);
    return WSAGetLastError() + (int)(s > 0) + (w.wHighVersion & 1);
}
