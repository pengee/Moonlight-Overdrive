#pragma once
#ifdef __cplusplus
extern "C" {
#endif
extern int errno;
#define EPERM 1
#define ENOENT 2
#define EIO 5
#define EBADF 9
#define ENOMEM 12
#define EACCES 13
#define EEXIST 17
#define EISDIR 21
#define ENOTDIR 20
#define ENOSPC 28
#define EMFILE 24
#define ERANGE 34
#define EINVAL 22
#define EDEADLK 35
#define EBUSY 16
#define ETIMEDOUT 110
#define EINTR 4

#ifdef __cplusplus
}
#endif
