/*
 * PROJECT:     LiberNT Network folder
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     IPv4 WS-Discovery results for the shell and standalone browser
 */
#pragma once

struct LanResults
{
    unsigned Count;
    struct Entry
    {
        unsigned long Address;
        wchar_t Path[18];
        bool Computer;
        bool TrailingSlash;
        WCHAR Uuid[37];
        WCHAR Name[64];
    } Items[128];
};

unsigned long DiscoverLan(LanResults &results, unsigned waitMs);
bool ReadLanReply(LanResults &results, unsigned long address, const BYTE *data, DWORD size, const WCHAR *id);

bool ResolveComputerName(const LanResults::Entry &entry, WCHAR (&name)[64]);
bool ReadComputerName(IStream *input, LPCWSTR id, WCHAR (&name)[64]);
void ResolvePublishedNames(LanResults &results);
