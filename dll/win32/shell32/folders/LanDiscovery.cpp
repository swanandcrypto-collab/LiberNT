/*
 * PROJECT:     LiberNT Network folder
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Bounded WS-Discovery for the local IPv4 multicast interface
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <xmllite.h>
#include <strsafe.h>
#include "LanDiscovery.h"

static const WCHAR Addressing[] = L"http://schemas.xmlsoap.org/ws/2004/08/addressing";
static const WCHAR Discovery[] = L"http://schemas.xmlsoap.org/ws/2005/04/discovery";
static const WCHAR Soap[] = L"http://www.w3.org/2003/05/soap-envelope";

static bool IsElement(IXmlReader *xml, LPCWSTR ns, LPCWSTR name)
{
    LPCWSTR uri, local;
    return SUCCEEDED(xml->GetNamespaceUri(&uri, NULL)) && uri && !wcscmp(uri, ns) &&
           SUCCEEDED(xml->GetLocalName(&local, NULL)) && local && !wcscmp(local, name);
}

static bool HasType(LPCWSTR value, LPCWSTR type)
{
    const WCHAR *space = L" \r\n\t";
    while (*value)
    {
        value += wcsspn(value, space);
        size_t size = wcscspn(value, space);
        size_t offset = 0;
        while (offset < size && value[offset] != L':')
            ++offset;
        if (offset < size && size - offset - 1 == wcslen(type) &&
            !wcsncmp(value + offset + 1, type, size - offset - 1))
            return true;
        value += size;
    }
    return false;
}

static bool ExtractEndpoint(LPCWSTR addresses, ULONG address, WCHAR (&uuid)[37], bool &slash)
{
    const BYTE *p = reinterpret_cast<const BYTE *>(&address);
    if (!(p[0] == 10 || (p[0] == 172 && p[1] >= 16 && p[1] <= 31) ||
          (p[0] == 192 && p[1] == 168) || (p[0] == 169 && p[1] == 254)))
        return false;
    WCHAR prefix[48];
    StringCchPrintfW(prefix, ARRAYSIZE(prefix), L"http://%u.%u.%u.%u:5357/",
                     (unsigned)p[0], (unsigned)p[1], (unsigned)p[2], (unsigned)p[3]);
    const size_t length = wcslen(prefix);
    while (*addresses)
    {
        addresses += wcsspn(addresses, L" \r\n\t");
        size_t count = wcscspn(addresses, L" \r\n\t");
        if ((count == length + 36 || (count == length + 37 && addresses[length+36] == L'/')) &&
            !_wcsnicmp(prefix, addresses, length))
        {
            LPCWSTR value = addresses + length;
            bool valid = true;
            for (int i = 0; i < 36; ++i)
            {
                if (i == 8 || i == 13 || i == 18 || i == 23)
                    valid &= value[i] == L'-';
                else
                    valid &= wcschr(L"0123456789abcdefABCDEF", value[i]) != NULL;
            }
            if (valid)
            {
                StringCchCopyNW(uuid, ARRAYSIZE(uuid), value, 36);
                slash = count == length + 37;
                return true;
            }
        }
        addresses += count;
    }
    return false;
}

static bool ParseReply(IXmlReader *xml, IStream *stream, LPCWSTR id, bool &computer, ULONG address,
                       WCHAR (&uuid)[37], bool &slash)
{
    if (FAILED(xml->SetProperty(XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit)) ||
        FAILED(xml->SetProperty(XmlReaderProperty_MaxElementDepth, 24)) ||
        FAILED(xml->SetInput(stream)))
        return false;

    enum Node { Other, Envelope, Header, Body, Relation, Matches, Match, Types, Addresses };
    Node path[7] = {};
    bool related = false, device = false;
    XmlNodeType type;
    HRESULT hr;
    while ((hr = xml->Read(&type)) == S_OK)
    {
        UINT depth;
        if (FAILED(xml->GetDepth(&depth)))
            return false;
        if (depth >= ARRAYSIZE(path))
            continue;
        Node parent = depth ? path[depth - 1] : Other;
        if (type == XmlNodeType_Element)
        {
            Node node = Other;
            if (!depth && IsElement(xml, Soap, L"Envelope"))
                node = Envelope;
            else if (parent == Envelope && IsElement(xml, Soap, L"Header"))
                node = Header;
            else if (parent == Envelope && IsElement(xml, Soap, L"Body"))
                node = Body;
            else if (parent == Header && IsElement(xml, Addressing, L"RelatesTo"))
                node = Relation;
            else if (parent == Body && IsElement(xml, Discovery, L"ProbeMatches"))
                node = Matches;
            else if (parent == Matches && IsElement(xml, Discovery, L"ProbeMatch"))
                node = Match;
            else if (parent == Match && IsElement(xml, Discovery, L"Types"))
                node = Types;
            else if (parent == Match && IsElement(xml, Discovery, L"XAddrs"))
                node = Addresses;
            path[depth] = node;
        }
        else if (type == XmlNodeType_Text && (parent == Relation || parent == Types || parent == Addresses))
        {
            LPCWSTR value;
            if (FAILED(xml->GetValue(&value, NULL)) || !value)
                return false;
            if (parent == Relation)
                related = !_wcsicmp(value, id);
            else if (parent == Addresses)
                ExtractEndpoint(value, address, uuid, slash);
            else
            {
                computer |= HasType(value, L"Computer");
                device |= HasType(value, L"Device");
            }
        }
    }
    return hr == S_FALSE && related && (computer || device);
}

bool ReadLanReply(LanResults &results, ULONG address, const BYTE *data, DWORD size, LPCWSTR id)
{
    const BYTE *ip = reinterpret_cast<const BYTE *>(&address);
    if (!size || size > 16384 || !ip[0] || ip[0] == 127 || ip[0] >= 224)
        return false;

    IStream *stream = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stream)))
        return false;
    LARGE_INTEGER start = {};
    ULONG written = 0;
    if (FAILED(stream->Write(data, size, &written)) || written != size ||
        FAILED(stream->Seek(start, STREAM_SEEK_SET, NULL)))
    {
        stream->Release();
        return false;
    }
    IXmlReader *reader = NULL;
    bool accepted = false, computer = false, slash = false;
    WCHAR uuid[37] = {};
    const IID readerId = {0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
    if (SUCCEEDED(CreateXmlReader(readerId, (void **)&reader, NULL)))
    {
        accepted = ParseReply(reader, stream, id, computer, address, uuid, slash);
        reader->Release();
    }
    stream->Release();
    if (!accepted)
        return false;

    for (unsigned i = 0; i < results.Count; ++i)
    {
        if (results.Items[i].Address == address)
        {
            results.Items[i].Computer |= computer;
            if (computer && *uuid)
            {
                StringCchCopyW(results.Items[i].Uuid, 37, uuid);
                results.Items[i].TrailingSlash = slash;
            }
            return true;
        }
    }
    if (results.Count >= ARRAYSIZE(results.Items))
        return false;

    LanResults::Entry &entry = results.Items[results.Count++];
    ZeroMemory(&entry, sizeof(entry));
    if (computer && *uuid)
    {
        StringCchCopyW(entry.Uuid, 37, uuid);
        entry.TrailingSlash = slash;
    }
    entry.Address = address;
    entry.Computer = computer;
    StringCchPrintfW(entry.Path, ARRAYSIZE(entry.Path), L"\\\\%u.%u.%u.%u",
                     (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3]);
    return true;
}

static DWORD QueryLan(SOCKET sock, LanResults &results, unsigned waitMs)
{
    GUID guid;
    WCHAR uuid[40], id[55];
    char probe[1024];
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, uuid, ARRAYSIZE(uuid)))
        return ERROR_GEN_FAILURE;
    uuid[37] = 0;
    StringCchPrintfW(id, ARRAYSIZE(id), L"urn:uuid:%ls", uuid + 1);
    CharLowerBuffW(id, (DWORD)wcslen(id));
    if (FAILED(StringCchPrintfA(probe, ARRAYSIZE(probe),
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'"
        " xmlns:a='http://schemas.xmlsoap.org/ws/2004/08/addressing'"
        " xmlns:d='http://schemas.xmlsoap.org/ws/2005/04/discovery'"
        " xmlns:p='http://schemas.xmlsoap.org/ws/2006/02/devprof'>"
        "<s:Header><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>"
        "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
        "<a:MessageID>%ls</a:MessageID></s:Header>"
        "<s:Body><d:Probe><d:Types>p:Device</d:Types></d:Probe></s:Body></s:Envelope>", id)))
        return ERROR_INVALID_DATA;

    DWORD ttl = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof(ttl)) == SOCKET_ERROR)
        return WSAGetLastError();
    sockaddr_in group = {};
    group.sin_family = AF_INET;
    group.sin_port = htons(3702);
    group.sin_addr.s_addr = inet_addr("239.255.255.250");
    if (sendto(sock, probe, (int)strlen(probe), 0, (sockaddr *)&group, sizeof(group)) == SOCKET_ERROR)
        return WSAGetLastError();

    DWORD start = GetTickCount();
    for (unsigned n = 0; n < 256; ++n)
    {
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= waitMs)
            break;
        DWORD left = waitMs - elapsed;
        timeval timeout = { (long)(left / 1000), (long)(left % 1000) * 1000 };
        fd_set set;
        FD_ZERO(&set);
        FD_SET(sock, &set);
        int ready = select(0, &set, NULL, NULL, &timeout);
        if (!ready)
            break;
        if (ready == SOCKET_ERROR)
            return WSAGetLastError();
        BYTE packet[16384];
        sockaddr_in from = {};
        int len = sizeof(from);
        int received = recvfrom(sock, (char *)packet, sizeof(packet), 0, (sockaddr *)&from, &len);
        if (received > 0)
            ReadLanReply(results, from.sin_addr.s_addr, packet, received, id);
    }
    return ERROR_SUCCESS;
}

DWORD DiscoverLan(LanResults &results, unsigned waitMs)
{
    results.Count = 0;
    WSADATA wsa;
    int error = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (error)
        return error;
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    DWORD status = sock == INVALID_SOCKET ? WSAGetLastError() : QueryLan(sock, results, waitMs);
    if (sock != INVALID_SOCKET)
        closesocket(sock);
    WSACleanup();
    return status;
}
