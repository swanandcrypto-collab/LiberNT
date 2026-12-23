/*
 * PROJECT:     LiberNT Network folder
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Obtain the computer name published by a WS-Discovery responder.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <xmllite.h>
#include <objbase.h>
#include <strsafe.h>
#include "LanDiscovery.h"

static bool Element(IXmlReader *xml, LPCWSTR ns, LPCWSTR key)
{
    LPCWSTR uri, name;
    return SUCCEEDED(xml->GetNamespaceUri(&uri, NULL)) && uri && !wcscmp(uri, ns) &&
           SUCCEEDED(xml->GetLocalName(&name, NULL)) && name && !wcscmp(name, key);
}

static bool PublishedName(IXmlReader *xml, IStream *input, LPCWSTR id, WCHAR (&name)[64])
{
    if (FAILED(xml->SetProperty(XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit)) ||
        FAILED(xml->SetProperty(XmlReaderProperty_MaxElementDepth, 24)) ||
        FAILED(xml->SetInput(input)))
        return false;

    const WCHAR soap[] = L"http://www.w3.org/2003/05/soap-envelope";
    enum Node { None, Envelope, Header, Relation, Body, Computer };
    Node path[26] = {};
    bool related = false;
    WCHAR label[64] = {};
    HRESULT hr;
    XmlNodeType type;
    while ((hr = xml->Read(&type)) == S_OK)
    {
        UINT depth;
        if (FAILED(xml->GetDepth(&depth)) || depth >= ARRAYSIZE(path))
            return false;
        Node parent = depth ? path[depth - 1] : None;
        if (type == XmlNodeType_Element)
        {
            Node current = None;
            if (!depth && Element(xml, soap, L"Envelope"))
                current = Envelope;
            else if (parent == Envelope && Element(xml, soap, L"Header"))
                current = Header;
            else if (parent == Header && Element(xml, L"http://schemas.xmlsoap.org/ws/2004/08/addressing", L"RelatesTo"))
                current = Relation;
            else if (parent == Envelope && Element(xml, soap, L"Body"))
                current = Body;
            else if (parent == Body)
                current = Element(xml, L"http://schemas.microsoft.com/windows/pub/2005/07", L"Computer") ? Computer : Body;
            path[depth] = current;
        }
        else if (type == XmlNodeType_Text && (parent == Relation || parent == Computer))
        {
            LPCWSTR text;
            if (FAILED(xml->GetValue(&text, NULL)) || !text)
                return false;
            if (parent == Relation)
                related = !_wcsicmp(text, id);
            else
            {
                size_t n = wcscspn(text, L"/");
                if (!n || n >= ARRAYSIZE(label)) return false;
                for (size_t i = 0; i < n; ++i)
                {
                    WCHAR c = text[i];
                    if (!(c >= L'A' && c <= L'Z') && !(c >= L'a' && c <= L'z') &&
                        !(c >= L'0' && c <= L'9') && c != L'-' && c != L'_')
                        return false;
                }
                StringCchCopyNW(label, ARRAYSIZE(label), text, n);
            }
        }
    }
    return hr == S_FALSE && related && *label && SUCCEEDED(StringCchCopyW(name, ARRAYSIZE(name), label));
}

bool ReadComputerName(IStream *input, LPCWSTR id, WCHAR (&name)[64])
{
    LARGE_INTEGER start = {};
    IXmlReader *reader = NULL;
    const IID readerId = {0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
    if (FAILED(input->Seek(start, STREAM_SEEK_SET, NULL)) ||
        FAILED(CreateXmlReader(readerId, (void **)&reader, NULL)))
        return false;
    bool ok = PublishedName(reader, input, id, name);
    reader->Release();
    return ok;
}

static bool Fetch(HINTERNET req, LPCWSTR uuid, WCHAR (&name)[64])
{
    DWORD flags = WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
    if (!WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &flags, sizeof(flags)))
        return false;
    GUID guid;
    WCHAR token[40], id[48];
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, token, ARRAYSIZE(token))) return false;
    token[37] = 0;
    StringCchPrintfW(id, ARRAYSIZE(id), L"urn:uuid:%ls", token + 1);
    CharLowerBuffW(id, (DWORD)wcslen(id));
    char body[1024];
    if (FAILED(StringCchPrintfA(body, ARRAYSIZE(body),
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'"
        " xmlns:a='http://schemas.xmlsoap.org/ws/2004/08/addressing'><s:Header>"
        "<a:To>urn:uuid:%ls</a:To><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</a:Action>"
        "<a:MessageID>%ls</a:MessageID><a:ReplyTo>"
        "<a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>"
        "</a:ReplyTo></s:Header><s:Body/></s:Envelope>", uuid, id)))
        return false;
    DWORD len = (DWORD)strlen(body);
    DWORD status = 0, size = sizeof(status);
    if (!WinHttpSendRequest(req, L"Content-Type: application/soap+xml; charset=utf-8\r\n", (DWORD)-1,
                            body, len, len, 0) || !WinHttpReceiveResponse(req, NULL) ||
        !WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             NULL, &status, &size, NULL) || status != 200)
        return false;
    IStream *stream = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stream))) return false;
    DWORD total = 0, start = GetTickCount();
    BYTE buffer[4096];
    bool success = false;
    while (GetTickCount() - start < 1200)
    {
        DWORD got = 0;
        if (!WinHttpReadData(req, buffer, sizeof(buffer), &got)) break;
        if (!got)
        {
            success = ReadComputerName(stream, id, name);
            break;
        }
        total += got;
        ULONG written = 0;
        if (total > 65536 || FAILED(stream->Write(buffer, got, &written)) || written != got) break;
    }
    stream->Release();
    return success;
}

bool ResolveComputerName(const LanResults::Entry &item, WCHAR (&name)[64])
{
    if (!item.Computer || !item.Uuid[0]) return false;
    HINTERNET session = WinHttpOpen(L"LiberNT Network", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!session) return false;
    bool success = false;
    if (WinHttpSetTimeouts(session, 500, 650, 650, 850))
    {
        HINTERNET server = WinHttpConnect(session, item.Path + 2, 5357, 0);
        if (server)
        {
            WCHAR target[42];
            StringCchPrintfW(target, ARRAYSIZE(target), item.TrailingSlash ? L"/%ls/" : L"/%ls", item.Uuid);
            HINTERNET req = WinHttpOpenRequest(server, L"POST", target, NULL, NULL, NULL, 0);
            if (req)
            {
                success = Fetch(req, item.Uuid, name);
                WinHttpCloseHandle(req);
            }
            WinHttpCloseHandle(server);
        }
    }
    WinHttpCloseHandle(session);
    return success;
}

struct NameBatch
{
    HMODULE Module;
    LONG References;
    LONG Next;
    LONG Completed[128];
    DWORD Started;
    LanResults Items;
};

static void ReleaseBatch(NameBatch *batch)
{
    if (!InterlockedDecrement(&batch->References))
        HeapFree(GetProcessHeap(), 0, batch);
}

static DWORD WINAPI NameWorker(void *parameter)
{
    NameBatch *batch = static_cast<NameBatch *>(parameter);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    while (GetTickCount() - batch->Started < 800)
    {
        LONG i = InterlockedIncrement(&batch->Next) - 1;
        if ((unsigned)i >= batch->Items.Count) break;
        LanResults::Entry &entry = batch->Items.Items[i];
        if (ResolveComputerName(entry, entry.Name))
            InterlockedExchange(&batch->Completed[i], 1);
    }
    if (SUCCEEDED(hr)) CoUninitialize();
    HMODULE module = batch->Module;
    ReleaseBatch(batch);
    FreeLibraryAndExitThread(module, 0);
    return 0;
}

void ResolvePublishedNames(LanResults &results)
{
    unsigned count = 0;
    for (unsigned i = 0; i < results.Count; ++i)
        if (results.Items[i].Uuid[0]) ++count;
    if (!count) return;
    NameBatch *batch = (NameBatch *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(NameBatch));
    if (!batch) return;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&NameWorker), &batch->Module))
    {
        HeapFree(GetProcessHeap(), 0, batch);
        return;
    }
    batch->References = 1;
    batch->Items.Count = results.Count;
    CopyMemory(batch->Items.Items, results.Items, results.Count * sizeof(results.Items[0]));
    batch->Started = GetTickCount();
    HANDLE workers[6];
    DWORD started = 0;
    for (unsigned i = 0; i < count && i < ARRAYSIZE(workers); ++i)
    {
        HMODULE module;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(&NameWorker), &module))
            break;
        InterlockedIncrement(&batch->References);
        HANDLE thread = CreateThread(NULL, 0, NameWorker, batch, 0, NULL);
        if (thread) workers[started++] = thread;
        else { ReleaseBatch(batch); FreeLibrary(module); }
    }
    if (started) WaitForMultipleObjects(started, workers, TRUE, 850);
    for (DWORD i = 0; i < started; ++i) CloseHandle(workers[i]);
    for (unsigned i = 0; i < results.Count; ++i)
        if (InterlockedCompareExchange(&batch->Completed[i], 1, 1))
            StringCchCopyW(results.Items[i].Name, 64, batch->Items.Items[i].Name);
    ReleaseBatch(batch);
}
