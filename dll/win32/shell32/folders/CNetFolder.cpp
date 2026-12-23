/*
 *    Network Places (Neighbourhood) folder
 *
 *    Copyright 1997                Marcus Meissner
 *    Copyright 1998, 1999, 2002    Juergen Schmied
 *    Copyright 2003              Mike McCormack for Codeweavers
 *    Copyright 2009              Andrew Hill
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <precomp.h>
#include "LanDiscovery.h"
#include "LanShares.h"

WINE_DEFAULT_DEBUG_CHANNEL (shell);

#define HACKY_UNC_PATHS

#ifdef HACKY_UNC_PATHS
// Keep the routing path first. A second string is a display label only.
static LPITEMIDLIST MakePlace(LPCWSTR path, LPCWSTR label = NULL)
{
    size_t n = wcslen(path) + 1, m = label && *label ? wcslen(label) + 1 : 0;
    if (n > MAX_PATH || m > MAX_PATH) return NULL;
    WORD bytes = (WORD)(sizeof(WORD) + (n + m) * sizeof(WCHAR));
    LPITEMIDLIST item = (LPITEMIDLIST)SHAlloc(bytes + sizeof(WORD));
    if (!item) return NULL;
    item->mkid.cb = bytes;
    CopyMemory(item->mkid.abID, path, n * sizeof(WCHAR));
    if (m) CopyMemory(item->mkid.abID + n * sizeof(WCHAR), label, m * sizeof(WCHAR));
    ZeroMemory((BYTE*)item + bytes, sizeof(WORD));
    return item;
}

LPITEMIDLIST ILCreateFromNetworkPlaceW(LPCWSTR path)
{
    return MakePlace(path);
}

static LPCWSTR PlaceText(LPCITEMIDLIST pidl, bool display = false)
{
    if (!pidl || pidl->mkid.cb < 10 || pidl->mkid.cb % 2) return NULL;
    LPCWSTR path = (LPCWSTR)pidl->mkid.abID;
    size_t count = (pidl->mkid.cb - sizeof(WORD)) / sizeof(WCHAR);
    if (path[0] != L'\\' || path[1] != L'\\' || !path[2] || path[count-1]) return NULL;
    size_t n = wcslen(path) + 1;
    if (display && n < count && path[n]) return path + n;
    return path;
}

static LPCWSTR ServerOf(LPCITEMIDLIST root)
{
    LPCWSTR path = root ? PlaceText(ILFindLastID(root)) : NULL;
    return IsComputerPath(path) ? path : NULL;
}
#endif

/***********************************************************************
*   IShellFolder implementation
*/

HRESULT CNetFolderExtractIcon_CreateInstance(LPCITEMIDLIST pidl, REFIID riid, LPVOID * ppvOut)
{
    CComPtr<IDefaultExtractIconInit> initIcon;
    HRESULT hr = SHCreateDefaultExtractIcon(IID_PPV_ARG(IDefaultExtractIconInit, &initIcon));
    if (FAILED_UNEXPECTEDLY(hr))
        return hr;

    initIcon->SetNormalIcon(swShell32Name, -IDI_SHELL_NETWORK_FOLDER);

    return initIcon->QueryInterface(riid, ppvOut);
}

HRESULT CALLBACK NetFolderMenuCallback(IShellFolder *psf,
                                       HWND         hwnd,
                                       IDataObject  *pdtobj,
                                       UINT         uMsg,
                                       WPARAM       wParam,
                                       LPARAM       lParam)
{
    return SHELL32_DefaultContextMenuCallBack(psf, pdtobj, uMsg);
}

class CNetFolderEnum :
    public CEnumIDListBase
{
    public:
        CNetFolderEnum();
        ~CNetFolderEnum();
        HRESULT WINAPI Initialize(HWND hwndOwner, DWORD dwFlags, LPCWSTR server);
        BOOL CreateMyCompEnumList(DWORD dwFlags);
        void EnumerateRec(LPNETRESOURCE lpNet, unsigned depth);
        bool OutOfMemory = false;
        void AddPlace(LPCWSTR path, LPCWSTR label = NULL);

        BEGIN_COM_MAP(CNetFolderEnum)
        COM_INTERFACE_ENTRY_IID(IID_IEnumIDList, IEnumIDList)
        END_COM_MAP()
};

static shvheader NetworkPlacesSFHeader[] = {
    {IDS_SHV_COLUMN_NAME, SHCOLSTATE_TYPE_STR | SHCOLSTATE_ONBYDEFAULT, LVCFMT_RIGHT, 15},
    {IDS_SHV_COLUMN_CATEGORY, SHCOLSTATE_TYPE_STR | SHCOLSTATE_ONBYDEFAULT, LVCFMT_RIGHT, 10},
    {IDS_SHV_COLUMN_WORKGROUP, SHCOLSTATE_TYPE_STR | SHCOLSTATE_ONBYDEFAULT, LVCFMT_RIGHT, 15},
    {IDS_SHV_COLUMN_NETLOCATION, SHCOLSTATE_TYPE_STR | SHCOLSTATE_ONBYDEFAULT, LVCFMT_RIGHT, 15}
};

#define COLUMN_NAME          0
#define COLUMN_CATEGORY      1
#define COLUMN_WORKGROUP     2
#define COLUMN_NETLOCATION   3

#define NETWORKPLACESSHELLVIEWCOLUMNS 4

CNetFolderEnum::CNetFolderEnum()
{
}

CNetFolderEnum::~CNetFolderEnum()
{
}

static bool AddDiskShare(void *context, LPCWSTR path, LPCWSTR name)
{
    CNetFolderEnum *items = static_cast<CNetFolderEnum *>(context);
    items->AddPlace(path, name);
    return !items->OutOfMemory;
}

HRESULT WINAPI CNetFolderEnum::Initialize(HWND hwndOwner, DWORD dwFlags, LPCWSTR server)
{
    if (!server) return CreateMyCompEnumList(dwFlags) ? S_OK : E_OUTOFMEMORY;
    if (!(dwFlags & SHCONTF_FOLDERS) || (dwFlags & (SHCONTF_FASTITEMS | SHCONTF_NAVIGATION_ENUM))) return S_OK;
    DWORD status = VisitDiskShares(server, AddDiskShare, this);
    if (status && hwndOwner)
    {
        WCHAR reason[512] = {}, text[600];
        FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, status, 0, reason, ARRAYSIZE(reason), NULL);
        StringCchPrintfW(text, ARRAYSIZE(text), L"%lu\n%ls", status, reason);
        MessageBoxW(hwndOwner, text, server, MB_ICONWARNING | MB_OK);
    }
    return HRESULT_FROM_WIN32(status);
}

void CNetFolderEnum::AddPlace(LPCWSTR path, LPCWSTR label)
{
    if (!path || !PathIsUNCW(path) || wcslen(path) >= MAX_PATH || OutOfMemory) return;
    for (ENUMLIST *p = mpFirst; p; p = p->pNext)
        if (!lstrcmpiW((LPCWSTR)p->pidl->mkid.abID, path)) return;
    LPITEMIDLIST pidl = MakePlace(path, label);
    if (!pidl || !AddToEnumList(pidl))
    {
        ILFree(pidl);
        OutOfMemory = true;
    }
}

void CNetFolderEnum::EnumerateRec(LPNETRESOURCE lpNet, unsigned depth)
{
    HANDLE handle;
    if (depth >= 16 || WNetOpenEnum(RESOURCE_GLOBALNET, RESOURCETYPE_DISK, 0, lpNet, &handle) != WN_SUCCESS)
        return;

    DWORD capacity = 4096;
    LPNETRESOURCE resources = (LPNETRESOURCE)CoTaskMemAlloc(capacity);
    if (!resources)
        OutOfMemory = true;
    while (!OutOfMemory)
    {
        DWORD bytes = capacity, count = (DWORD)-1;
        ZeroMemory(resources, capacity);
        DWORD status = WNetEnumResource(handle, &count, resources, &bytes);
        if (status == WN_MORE_DATA && bytes > capacity && bytes <= 1024 * 1024)
        {
            LPNETRESOURCE larger = (LPNETRESOURCE)CoTaskMemRealloc(resources, bytes);
            if (!larger)
            {
                OutOfMemory = true;
                break;
            }
            resources = larger;
            capacity = bytes;
            continue;
        }
        if (status != WN_SUCCESS || !count || count > capacity / sizeof(*resources))
            break;

        for (DWORD i = 0; i < count && !OutOfMemory; ++i)
        {
            if (resources[i].dwUsage & RESOURCEUSAGE_CONTAINER)
                EnumerateRec(&resources[i], depth + 1);
            else
                AddPlace(resources[i].lpRemoteName);
        }
    }
    CoTaskMemFree(resources);
    WNetCloseEnum(handle);
}

BOOL CNetFolderEnum::CreateMyCompEnumList(DWORD dwFlags)
{
    if (!(dwFlags & SHCONTF_FOLDERS))
        return TRUE;

    if (!(dwFlags & SHCONTF_FASTITEMS))
    {
        LanResults results;
        if (DiscoverLan(results, 1500) == ERROR_SUCCESS)
        {
            ResolvePublishedNames(results);
            for (unsigned i = 0; i < results.Count; ++i)
            {
                if (results.Items[i].Computer)
                    AddPlace(results.Items[i].Path, results.Items[i].Name);
            }
        }
    }
    if (!OutOfMemory) EnumerateRec(NULL, 0);
    return !OutOfMemory;
}

/**************************************************************************
 * CNetFolder background context menu
 */
static HRESULT CALLBACK CNetFolderBackgroundMenuCB(IShellFolder *psf, HWND hwnd, IDataObject *pdtobj,
                                                   UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    enum { IDC_PROPERTIES };
    if (uMsg == DFM_INVOKECOMMAND && wParam == IDC_PROPERTIES)
    {
        return SHELL_ExecuteControlPanelCPL(hwnd, L"ncpa.cpl") ? S_OK : E_FAIL;
    }
    else if (uMsg == DFM_MERGECONTEXTMENU) // TODO: DFM_MERGECONTEXTMENU_BOTTOM
    {
        QCMINFO *pqcminfo = (QCMINFO*)lParam;
        HMENU hpopup = CreatePopupMenu();
        _InsertMenuItemW(hpopup, 0, TRUE, IDC_PROPERTIES, MFT_STRING, MAKEINTRESOURCEW(IDS_PROPERTIES), MFS_ENABLED);
        pqcminfo->idCmdFirst = Shell_MergeMenus(pqcminfo->hmenu, hpopup, pqcminfo->indexMenu, pqcminfo->idCmdFirst, pqcminfo->idCmdLast, MM_ADDSEPARATOR);
        DestroyMenu(hpopup);
        return S_OK;
    }
    return SHELL32_DefaultContextMenuCallBack(psf, pdtobj, uMsg);
}

/**************************************************************************
 * CNetFolder
 */

HRESULT WINAPI CNetFolder::CallBack(IShellFolder *psf, HWND hwndOwner, IDataObject *pdtobj, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    return CNetFolderBackgroundMenuCB(psf, hwndOwner, pdtobj, uMsg, wParam, lParam);
}

CNetFolder::CNetFolder()
{
    pidlRoot = NULL;
}

CNetFolder::~CNetFolder()
{
    if (pidlRoot)
        SHFree(pidlRoot);
}

/**************************************************************************
*    CNetFolder::ParseDisplayName
*/
HRESULT WINAPI CNetFolder::ParseDisplayName(HWND hwndOwner, LPBC pbcReserved, LPOLESTR lpszDisplayName,
        DWORD *pchEaten, PIDLIST_RELATIVE *ppidl, DWORD *pdwAttributes)
{
    if (!ppidl) return E_POINTER;
    *ppidl = NULL;
    if (!lpszDisplayName || !*lpszDisplayName) return E_INVALIDARG;
    WCHAR path[MAX_PATH];
    LPCWSTR server = ServerOf(pidlRoot);
    HRESULT hr = server && !PathIsUNCW(lpszDisplayName)
        ? StringCchPrintfW(path, MAX_PATH, L"%ls\\%ls", server, lpszDisplayName)
        : StringCchCopyW(path, MAX_PATH, lpszDisplayName);
    if (FAILED(hr)) return hr;
    if (!PathIsUNCW(path) || !path[2] || path[2] == L'?' || path[2] == L'.') return E_INVALIDARG;
    size_t len = wcslen(path);
    if (path[len - 1] == L'\\') path[len - 1] = 0;
    bool computer = IsComputerPath(path);
    if (!computer)
    {
        DWORD error = CheckSharePath(path);
        if (error) return HRESULT_FROM_WIN32(error);
    }
    *ppidl = MakePlace(path);
    if (!*ppidl) return E_OUTOFMEMORY;
    if (pchEaten) *pchEaten = (DWORD)wcslen(lpszDisplayName);
    if (pdwAttributes)
        *pdwAttributes &= SFGAO_CANLINK | SFGAO_FOLDER | SFGAO_HASSUBFOLDER |
                          SFGAO_FILESYSANCESTOR | (computer ? 0 : SFGAO_FILESYSTEM);
    return S_OK;
}

/**************************************************************************
*        CNetFolder::EnumObjects
*/
HRESULT WINAPI CNetFolder::EnumObjects(HWND hwndOwner, DWORD dwFlags, LPENUMIDLIST *ppEnumIDList)
{
    return ShellObjectCreatorInit<CNetFolderEnum>(hwndOwner, dwFlags, ServerOf(pidlRoot), IID_PPV_ARG(IEnumIDList, ppEnumIDList));
}

/**************************************************************************
*        CNetFolder::BindToObject
*/
HRESULT WINAPI CNetFolder::BindToObject(PCUIDLIST_RELATIVE pidl, LPBC pbcReserved, REFIID riid, LPVOID *ppvOut)
{
#ifdef HACKY_UNC_PATHS
    if (!ppvOut) return E_POINTER;
    *ppvOut = NULL;
    LPCWSTR path = PlaceText(pidl);
    if (!path) return E_INVALIDARG;
    if (IsComputerPath(path))
    {
        if (ServerOf(pidlRoot)) return E_INVALIDARG;
        LPITEMIDLIST first = ILCloneFirst(pidl);
        if (!first) return E_OUTOFMEMORY;
        LPITEMIDLIST full = ILCombine(pidlRoot, first);
        ILFree(first);
        if (!full) return E_OUTOFMEMORY;
        CComPtr<IShellFolder> child;
        HRESULT hr = ShellObjectCreatorInit<CNetFolder>(full, IID_PPV_ARG(IShellFolder, &child));
        ILFree(full);
        if (FAILED(hr)) return hr;
        LPCITEMIDLIST rest = ILGetNext(pidl);
        if (ILIsEmpty(rest)) return child->QueryInterface(riid, ppvOut);
        return child->BindToObject(rest, pbcReserved, riid, ppvOut);
    }
    /* Create the target folder info */
    PERSIST_FOLDER_TARGET_INFO pfti = {0};
    pfti.dwAttributes = -1;
    pfti.csidl = -1;
    if (FAILED(StringCchCopyW(pfti.szTargetParsingName, MAX_PATH, path))) return E_INVALIDARG;

    return SHELL32_BindToSF(pidlRoot, &pfti, pidl, &CLSID_ShellFSFolder, riid, ppvOut);
#else
    return E_NOTIMPL;
#endif
}

/**************************************************************************
*    CNetFolder::BindToStorage
*/
HRESULT WINAPI CNetFolder::BindToStorage(PCUIDLIST_RELATIVE pidl, LPBC pbcReserved, REFIID riid, LPVOID *ppvOut)
{
    FIXME("(%p)->(pidl=%p,%p,%s,%p) stub\n", this,
          pidl, pbcReserved, shdebugstr_guid (&riid), ppvOut);

    *ppvOut = NULL;
    return E_NOTIMPL;
}

/**************************************************************************
*     CNetFolder::CompareIDs
*/

HRESULT WINAPI CNetFolder::CompareIDs(LPARAM lParam, PCUIDLIST_RELATIVE pidl1, PCUIDLIST_RELATIVE pidl2)
{
    if (!pidl1 || !pidl2)
        return E_INVALIDARG;
    int result;
    if (!pidl1->mkid.cb || !pidl2->mkid.cb)
        result = (pidl1->mkid.cb != 0) - (pidl2->mkid.cb != 0);
    else
    {
        LPCWSTR a = PlaceText(pidl1), b = PlaceText(pidl2);
        if (!a || !b) return E_INVALIDARG;
        result = lstrcmpiW(a, b);
        if (!result && IsComputerPath(a))
            return CompareIDs(lParam, ILGetNext(pidl1), ILGetNext(pidl2));
    }
    return MAKE_HRESULT(SEVERITY_SUCCESS, 0, (USHORT)((result > 0) - (result < 0)));
}

/**************************************************************************
*    CNetFolder::CreateViewObject
*/
HRESULT WINAPI CNetFolder::CreateViewObject(HWND hwndOwner, REFIID riid, LPVOID *ppvOut)
{
    CComPtr<IShellView> pShellView;
    HRESULT hr = E_INVALIDARG;

    TRACE("(%p)->(hwnd=%p,%s,%p)\n", this,
          hwndOwner, shdebugstr_guid (&riid), ppvOut);

    if (!ppvOut)
        return hr;

    *ppvOut = NULL;

    if (IsEqualIID(riid, IID_IDropTarget))
    {
        WARN("IDropTarget not implemented\n");
        hr = E_NOTIMPL;
    }
    else if (IsEqualIID(riid, IID_IContextMenu))
    {
        hr = E_NOINTERFACE;
    }
    else if (IsEqualIID(riid, IID_IShellView))
    {
            SFV_CREATE sfvparams = {sizeof(SFV_CREATE), this};
            hr = SHCreateShellFolderView(&sfvparams, (IShellView**)ppvOut);
    }
    TRACE("-- (%p)->(interface=%p)\n", this, ppvOut);
    return hr;
}

/**************************************************************************
*  CNetFolder::GetAttributesOf
*/
HRESULT WINAPI CNetFolder::GetAttributesOf(UINT cidl, PCUITEMID_CHILD_ARRAY apidl, DWORD *rgfInOut)
{
    static const DWORD dwNethoodAttributes =
        SFGAO_STORAGE | SFGAO_HASPROPSHEET | SFGAO_STORAGEANCESTOR |
        SFGAO_FILESYSANCESTOR | SFGAO_FOLDER | SFGAO_FILESYSTEM | SFGAO_HASSUBFOLDER | SFGAO_CANRENAME | SFGAO_CANDELETE;
    HRESULT hr = S_OK;

    TRACE("(%p)->(cidl=%d apidl=%p mask=%p (0x%08x))\n", this,
          cidl, apidl, rgfInOut, rgfInOut ? *rgfInOut : 0);

    if (!rgfInOut)
        return E_INVALIDARG;
    if (cidl && !apidl)
        return E_INVALIDARG;

    if (*rgfInOut == 0)
        *rgfInOut = ~0;

    if (!cidl)
        *rgfInOut &= dwNethoodAttributes & ~(SFGAO_FILESYSTEM | SFGAO_CANRENAME | SFGAO_CANDELETE);
    else
    {
        *rgfInOut &= SFGAO_FILESYSTEM | SFGAO_CANLINK | SFGAO_FOLDER | SFGAO_HASSUBFOLDER | SFGAO_FILESYSANCESTOR;
        for (UINT i = 0; i < cidl; ++i)
            if (IsComputerPath(PlaceText(apidl[i]))) *rgfInOut &= ~SFGAO_FILESYSTEM;
    }

    /* make sure SFGAO_VALIDATE is cleared, some apps depend on that */
    *rgfInOut &= ~SFGAO_VALIDATE;

    TRACE("-- result=0x%08x\n", *rgfInOut);
    return hr;
}

/**************************************************************************
*    CNetFolder::GetUIObjectOf
*
* PARAMETERS
*  hwndOwner [in]  Parent window for any output
*  cidl      [in]  array size
*  apidl     [in]  simple pidl array
*  riid      [in]  Requested Interface
*  prgfInOut [   ] reserved
*  ppvObject [out] Resulting Interface
*
*/
HRESULT WINAPI CNetFolder::GetUIObjectOf(HWND hwndOwner, UINT cidl, PCUITEMID_CHILD_ARRAY apidl, REFIID riid,
        UINT * prgfInOut, LPVOID * ppvOut)
{
    LPVOID pObj = NULL;
    HRESULT hr = E_INVALIDARG;

    TRACE("(%p)->(%p,%u,apidl=%p,%s,%p,%p)\n", this,
          hwndOwner, cidl, apidl, shdebugstr_guid (&riid), prgfInOut, ppvOut);

    if (!ppvOut)
        return hr;

    *ppvOut = NULL;

    if (IsEqualIID(riid, IID_IContextMenu) && (cidl >= 1))
    {
        CRegKeyHandleArray keys;
        IContextMenu * pCm = NULL;
        AddClassKeyToArray(L"Folder", keys, keys);
        hr = CDefFolderMenu_Create2(pidlRoot, hwndOwner, cidl, apidl, this, NetFolderMenuCallback, keys, keys, &pCm);
        pObj = pCm;
    }
    else if (IsEqualIID(riid, IID_IDataObject) && (cidl >= 1))
    {
        IDataObject * pDo = NULL;
        hr = IDataObject_Constructor (hwndOwner, pidlRoot, apidl, cidl, TRUE, &pDo);
        pObj = pDo;
    }
    else if ((IsEqualIID(riid, IID_IExtractIconA) || IsEqualIID(riid, IID_IExtractIconW)) && (cidl == 1))
    {
        hr = CNetFolderExtractIcon_CreateInstance(apidl[0], riid, &pObj);
    }
    else if (IsEqualIID(riid, IID_IDropTarget) && (cidl >= 1))
    {
        IDropTarget * pDt = NULL;
        hr = this->QueryInterface(IID_PPV_ARG(IDropTarget, &pDt));
        pObj = pDt;
    }
    else
        hr = E_NOINTERFACE;

    if (SUCCEEDED(hr) && !pObj)
        hr = E_OUTOFMEMORY;

    *ppvOut = pObj;
    TRACE("(%p)->hr=0x%08x\n", this, hr);
    return hr;
}

/**************************************************************************
*    CNetFolder::GetDisplayNameOf
*
*/
HRESULT WINAPI CNetFolder::GetDisplayNameOf(PCUITEMID_CHILD pidl, DWORD dwFlags, LPSTRRET strRet)
{
    if (!strRet || !pidl || !pidl->mkid.cb)
        return E_INVALIDARG;

#ifdef HACKY_UNC_PATHS
    LPCWSTR text = PlaceText(pidl, !(dwFlags & SHGDN_FORPARSING));
    return text ? SHSetStrRet(strRet, text) : E_INVALIDARG;
#endif
    return E_NOTIMPL;
}

/**************************************************************************
*  CNetFolder::SetNameOf
*  Changes the name of a file object or subfolder, possibly changing its item
*  identifier in the process.
*
* PARAMETERS
*  hwndOwner [in]  Owner window for output
*  pidl      [in]  simple pidl of item to change
*  lpszName  [in]  the items new display name
*  dwFlags   [in]  SHGNO formatting flags
*  ppidlOut  [out] simple pidl returned
*/
HRESULT WINAPI CNetFolder::SetNameOf(HWND hwndOwner, PCUITEMID_CHILD pidl,    /*simple pidl */
                                     LPCOLESTR lpName, DWORD dwFlags, PITEMID_CHILD *pPidlOut)
{
    FIXME("(%p)->(%p,pidl=%p,%s,%u,%p)\n", this,
          hwndOwner, pidl, debugstr_w (lpName), dwFlags, pPidlOut);
    return E_FAIL;
}

HRESULT WINAPI CNetFolder::GetDefaultSearchGUID(GUID *pguid)
{
    FIXME("(%p)\n", this);
    return E_NOTIMPL;
}

HRESULT WINAPI CNetFolder::EnumSearches(IEnumExtraSearch ** ppenum)
{
    FIXME("(%p)\n", this);
    return E_NOTIMPL;
}

HRESULT WINAPI CNetFolder::GetDefaultColumn (DWORD dwRes, ULONG *pSort, ULONG *pDisplay)
{
    TRACE("(%p)\n", this);
    return E_NOTIMPL;
}

HRESULT WINAPI CNetFolder::GetDefaultColumnState(UINT iColumn, SHCOLSTATEF *pcsFlags)
{
    TRACE("(%p)\n", this);

    if (!pcsFlags || iColumn >= NETWORKPLACESSHELLVIEWCOLUMNS)
        return E_INVALIDARG;
    *pcsFlags = NetworkPlacesSFHeader[iColumn].colstate;
    return S_OK;
}

HRESULT WINAPI CNetFolder::GetDetailsEx(PCUITEMID_CHILD pidl, const SHCOLUMNID *pscid, VARIANT *pv)
{
    FIXME("(%p)\n", this);
    return E_NOTIMPL;
}

HRESULT WINAPI CNetFolder::GetDetailsOf(PCUITEMID_CHILD pidl, UINT iColumn, SHELLDETAILS *psd)
{
    if (iColumn >= NETWORKPLACESSHELLVIEWCOLUMNS)
        return E_FAIL;

    psd->fmt = NetworkPlacesSFHeader[iColumn].fmt;
    psd->cxChar = NetworkPlacesSFHeader[iColumn].cxChar;
    if (pidl == NULL)
        return SHSetStrRet(&psd->str, NetworkPlacesSFHeader[iColumn].colnameid);

    if (iColumn == COLUMN_NAME)
        return GetDisplayNameOf(pidl, SHGDN_NORMAL, &psd->str);
    if (iColumn == COLUMN_NETLOCATION)
        return GetDisplayNameOf(pidl, SHGDN_FORPARSING, &psd->str);

    FIXME("(%p)->(%p %i %p)\n", this, pidl, iColumn, psd);

    return E_NOTIMPL;
}

HRESULT WINAPI CNetFolder::MapColumnToSCID(UINT column, SHCOLUMNID *pscid)
{
    FIXME("(%p)\n", this);

    return E_NOTIMPL;
}

/************************************************************************
 *    CNetFolder::GetClassID
 */
HRESULT WINAPI CNetFolder::GetClassID(CLSID *lpClassId)
{
    TRACE("(%p)\n", this);

    if (!lpClassId)
        return E_POINTER;

    *lpClassId = CLSID_NetworkPlaces;

    return S_OK;
}

/************************************************************************
 *    CNetFolder::Initialize
 *
 * NOTES: it makes no sense to change the pidl
 */
HRESULT WINAPI CNetFolder::Initialize(PCIDLIST_ABSOLUTE pidl)
{
    if (pidlRoot)
        SHFree((LPVOID)pidlRoot);

    pidlRoot = ILClone(pidl);
    return pidlRoot ? S_OK : E_OUTOFMEMORY;
}

/**************************************************************************
 *    CNetFolder::GetCurFolder
 */
HRESULT WINAPI CNetFolder::GetCurFolder(PIDLIST_ABSOLUTE *pidl)
{
    TRACE("(%p)->(%p)\n", this, pidl);

    if (!pidl)
        return E_POINTER;

    *pidl = ILClone(pidlRoot);

    return S_OK;
}
