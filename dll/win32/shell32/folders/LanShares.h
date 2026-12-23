/*
 * PROJECT:     LiberNT Network folder
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Open a selected server through the operating system's existing providers.
 */
#pragma once
#include <lmcons.h>
#include <lmapibuf.h>
#include <lmshare.h>

inline bool IsComputerPath(LPCWSTR path)
{
    return path && path[0] == L'\\' && path[1] == L'\\' && path[2] &&
           path[2] != L'.' && path[2] != L'?' && !wcspbrk(path + 2, L"\\/:*?\"<>|");
}

inline DWORD CheckSharePath(LPCWSTR path)
{
    HANDLE handle = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) return GetLastError();
    BY_HANDLE_FILE_INFORMATION info;
    DWORD error = GetFileInformationByHandle(handle, &info) ?
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? ERROR_SUCCESS : ERROR_DIRECTORY) : GetLastError();
    CloseHandle(handle);
    return error;
}

typedef bool (*ShareVisitor)(void *context, LPCWSTR path, LPCWSTR name);

inline DWORD VisitDiskShares(LPCWSTR server, ShareVisitor visit, void *context)
{
    if (!IsComputerPath(server)) return ERROR_BAD_NET_NAME;
    DWORD resume = 0;
    for (int page = 0; page < 32; ++page)
    {
        DWORD count = 0, total = 0, previous = resume;
        LPBYTE buffer = NULL;
        DWORD error = NetShareEnum(const_cast<LPWSTR>(server), 1, &buffer, 65536, &count, &total, &resume);
        if (error == ERROR_SUCCESS || error == ERROR_MORE_DATA)
        {
            SHARE_INFO_1 *shares = reinterpret_cast<SHARE_INFO_1 *>(buffer);
            if (!shares && count) return ERROR_INVALID_DATA;
            for (DWORD i = 0; i < count; ++i)
            {
                LPCWSTR name = shares[i].shi1_netname;
                if (shares[i].shi1_type != STYPE_DISKTREE || !name || !*name ||
                    name[wcslen(name) - 1] == L'$' || wcspbrk(name, L"\\/:*?\"<>|") ||
                    !wcscmp(name, L".") || !wcscmp(name, L"..")) continue;
                WCHAR path[MAX_PATH];
                if (SUCCEEDED(StringCchPrintfW(path, MAX_PATH, L"%ls\\%ls", server, name)) &&
                    !visit(context, path, name))
                {
                    NetApiBufferFree(buffer);
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
            }
        }
        if (buffer) NetApiBufferFree(buffer);
        if (error != ERROR_MORE_DATA || !count || resume == previous) return error;
    }
    return ERROR_MORE_DATA;
}
