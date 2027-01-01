# ws2.dll - the unit's Winsock module (separate DLL, unlike desktop Windows where coredll hosts it).
# Names verified 2027-01-01 against ihu-dump-analysis/out/RAMIMAGE/modules/ws2.dll (export table).
# Plain types only: the generated header (imports_ws2.h) is included by ce-world code (arm_main.c);
# the mingw-world reaches the same ihu_x_ thunks through armbuild/ws2_rebind.h.
# WSASendMsg/WSARecvMsg are NOT here - not on the unit (Win10-era); winshim's fake-socket path
# replaces them (its WSAEOPNOTSUPP fallback for real sockets is the designed behavior on-device).
@dll ws2.dll
int WSAStartup(unsigned short req, void *data);
int WSACleanup(void);
int WSAGetLastError(void);
void WSASetLastError(int e);
unsigned int socket(int af, int type, int proto);
int closesocket(unsigned int s);
int bind(unsigned int s, const void *name, int namelen);
int connect(unsigned int s, const void *name, int namelen);
int send(unsigned int s, const char *d, int len, int flags);
int recv(unsigned int s, char *d, int len, int flags);
int sendto(unsigned int s, const char *d, int len, int flags, const void *to, int tolen);
int recvfrom(unsigned int s, char *d, int len, int flags, void *from, int *fromlen);
int select(int nfds, void *r, void *w, void *e, const void *tmo);
int ioctlsocket(unsigned int s, long cmd, unsigned long *argp);
int setsockopt(unsigned int s, int level, int opt, const char *val, int len);
int getsockopt(unsigned int s, int level, int opt, char *val, int *len);
int getsockname(unsigned int s, void *name, int *namelen);
int shutdown(unsigned int s, int how);
int WSAIoctl(unsigned int s, unsigned long code, const void *inb, unsigned long inlen, void *outb, unsigned long outlen, unsigned long *ret, void *ov, void *cr);
unsigned short htons(unsigned short h);
unsigned long htonl(unsigned long h);
unsigned short ntohs(unsigned short h);
unsigned long ntohl(unsigned long h);
unsigned long inet_addr(const char *cp);
