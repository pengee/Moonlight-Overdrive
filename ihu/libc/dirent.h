#pragma once
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
struct dirent
{
  char d_name[260];
};
typedef struct ihu_dir DIR;
DIR *opendir(const char *path);
struct dirent *readdir(DIR *d);
int closedir(DIR *d);

#ifdef __cplusplus
}
#endif
