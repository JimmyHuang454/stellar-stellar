#include <errno.h>
#include <dirent.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "file_scan.h"

int file_scan(const char *dir, file_handle *cb, void *arg)
{
    struct stat statbuf;
    struct dirent *entry;

    DIR *dp = opendir(dir);
    if (NULL == dp)
    {
        FILE_SCAN_LOG_ERROR("opendir %s failed, %s", dir, strerror(errno));
        return -1;
    }

    if (chdir(dir) == -1)
    {
        FILE_SCAN_LOG_ERROR("chdir %s failed, %s", dir, strerror(errno));
        goto error_out;
    }

    while ((entry = readdir(dp)))
    {
        if (lstat(entry->d_name, &statbuf) == -1)
        {
            FILE_SCAN_LOG_ERROR("lstat %s failed, %s", entry->d_name, strerror(errno));
            goto error_out;
        }

        if (S_IFDIR & statbuf.st_mode)
        {
            if (!strcmp(".", entry->d_name) || !strcmp("..", entry->d_name))
            {
                continue;
            }

            if (file_scan(entry->d_name, cb, arg) == -1)
            {
                goto error_out;
            }
        }
        else
        {
            if (cb(entry->d_name, arg) == -1)
            {
                goto error_out;
            }
        }
    }

    if (chdir("..") == -1)
    {
        FILE_SCAN_LOG_ERROR("chdir .. failed, %s", strerror(errno));
        goto error_out;
    }

    closedir(dp);
    return 0;

error_out:
    closedir(dp);
    return -1;
}
