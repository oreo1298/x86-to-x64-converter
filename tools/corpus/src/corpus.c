/* x2xcorpus32.exe: the corpus "application". Three modes:
 *   x2xcorpus32.exe                    print where it runs from and whether under WOW64
 *   x2xcorpus32.exe --log FILE         also append that line to FILE (Run keys, tasks)
 *   x2xcorpus32.exe --service          run as the X2XCorpusSvc service (start/stop only)
 * Build: tools/corpus/build-testbins.sh (mingw-w64, i686). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

static SERVICE_STATUS_HANDLE g_h;
static SERVICE_STATUS g_st;
static HANDLE g_stop;

static DWORD WINAPI handler(DWORD code, DWORD type, LPVOID data, LPVOID ctx) {
    (void)type; (void)data; (void)ctx;
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) {
        g_st.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_h, &g_st);
        SetEvent(g_stop);
    }
    return NO_ERROR;
}

static void WINAPI svcmain(DWORD argc, LPWSTR *argv) {
    (void)argc; (void)argv;
    g_h = RegisterServiceCtrlHandlerExW(L"X2XCorpusSvc", handler, NULL);
    if (!g_h) return;
    g_st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_st.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_st.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_h, &g_st);
    WaitForSingleObject(g_stop, INFINITE);
    g_st.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_h, &g_st);
}

int wmain(int argc, wchar_t **argv) {
    wchar_t self[MAX_PATH];
    BOOL wow = FALSE;
    if (argc > 1 && wcscmp(argv[1], L"--service") == 0) {
        SERVICE_TABLE_ENTRYW t[] = {{L"X2XCorpusSvc", svcmain}, {NULL, NULL}};
        return StartServiceCtrlDispatcherW(t) ? 0 : (int)GetLastError();
    }
    GetModuleFileNameW(NULL, self, MAX_PATH);
    IsWow64Process(GetCurrentProcess(), &wow);
    wprintf(L"x2xcorpus32 ok: %ls wow64=%d\n", self, wow);
    if (argc > 2 && wcscmp(argv[1], L"--log") == 0) {
        FILE *f = _wfopen(argv[2], L"a");
        if (!f) return 2;
        fwprintf(f, L"ran %ls wow64=%d\n", self, wow);
        fclose(f);
    }
    return 0;
}
