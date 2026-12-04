/* x2xcorpus32.dll: a minimal self-registering in-proc COM server (IUnknown only).
 * regsvr32 registers it the way a real installer's DLL does (its own DllRegisterServer),
 * so on x64 the 32-bit regsvr32 lands it in WOW6432Node exactly like a native install.
 * CLSID {A1C0E000-0000-4000-8000-00000000C001}, ProgID X2XCorpus.Object.1. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include <wchar.h>

static const CLSID CLSID_X2X = {0xa1c0e000, 0x0000, 0x4000, {0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01}};
#define CLSID_STR L"{A1C0E000-0000-4000-8000-00000000C001}"
#define PROGID L"X2XCorpus.Object.1"
static HMODULE g_mod;
static LONG g_locks;

typedef struct { IUnknownVtbl *lpVtbl; LONG ref; } Obj;

static HRESULT STDMETHODCALLTYPE obj_qi(IUnknown *self, REFIID riid, void **ppv) {
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; self->lpVtbl->AddRef(self); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE obj_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((Obj *)self)->ref); }
static ULONG STDMETHODCALLTYPE obj_release(IUnknown *self) {
    Obj *o = (Obj *)self;
    LONG r = InterlockedDecrement(&o->ref);
    if (r == 0) { HeapFree(GetProcessHeap(), 0, o); InterlockedDecrement(&g_locks); }
    return (ULONG)r;
}
static IUnknownVtbl obj_vtbl = {obj_qi, obj_addref, obj_release};

static HRESULT STDMETHODCALLTYPE cf_qi(IClassFactory *self, REFIID riid, void **ppv) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) { *ppv = self; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cf_addref(IClassFactory *self) { (void)self; return 2; }
static ULONG STDMETHODCALLTYPE cf_release(IClassFactory *self) { (void)self; return 1; }
static HRESULT STDMETHODCALLTYPE cf_create(IClassFactory *self, IUnknown *outer, REFIID riid, void **ppv) {
    Obj *o;
    HRESULT hr;
    (void)self;
    *ppv = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    o = (Obj *)HeapAlloc(GetProcessHeap(), 0, sizeof *o);
    if (!o) return E_OUTOFMEMORY;
    o->lpVtbl = &obj_vtbl;
    o->ref = 1;
    InterlockedIncrement(&g_locks);
    hr = obj_qi((IUnknown *)o, riid, ppv);
    obj_release((IUnknown *)o);
    return hr;
}
static HRESULT STDMETHODCALLTYPE cf_lock(IClassFactory *self, BOOL lock) {
    (void)self;
    if (lock) InterlockedIncrement(&g_locks); else InterlockedDecrement(&g_locks);
    return S_OK;
}
static IClassFactoryVtbl cf_vtbl = {cf_qi, cf_addref, cf_release, cf_create, cf_lock};
static struct { IClassFactoryVtbl *lpVtbl; } g_cf = {&cf_vtbl};

STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void **ppv) {
    if (!IsEqualCLSID(clsid, &CLSID_X2X)) { *ppv = NULL; return CLASS_E_CLASSNOTAVAILABLE; }
    return cf_qi((IClassFactory *)&g_cf, riid, ppv);
}
STDAPI DllCanUnloadNow(void) { return g_locks ? S_FALSE : S_OK; }

static LONG set_sz(const wchar_t *path, const wchar_t *name, const wchar_t *val) {
    HKEY k;
    LONG r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL);
    if (r) return r;
    r = RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return r;
}

STDAPI DllRegisterServer(void) {
    wchar_t p[MAX_PATH];
    if (!GetModuleFileNameW(g_mod, p, MAX_PATH)) return SELFREG_E_CLASS;
    if (set_sz(L"Software\\Classes\\CLSID\\" CLSID_STR, NULL, L"x2x corpus COM object") ||
        set_sz(L"Software\\Classes\\CLSID\\" CLSID_STR L"\\InprocServer32", NULL, p) ||
        set_sz(L"Software\\Classes\\CLSID\\" CLSID_STR L"\\InprocServer32", L"ThreadingModel", L"Both") ||
        set_sz(L"Software\\Classes\\CLSID\\" CLSID_STR L"\\ProgID", NULL, PROGID) ||
        set_sz(L"Software\\Classes\\" PROGID, NULL, L"x2x corpus COM object") ||
        set_sz(L"Software\\Classes\\" PROGID L"\\CLSID", NULL, CLSID_STR))
        return SELFREG_E_CLASS;
    return S_OK;
}

STDAPI DllUnregisterServer(void) {
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\" CLSID_STR);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\" PROGID);
    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) { g_mod = h; DisableThreadLibraryCalls(h); }
    return TRUE;
}
