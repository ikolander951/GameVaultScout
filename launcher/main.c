#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00

#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100
#endif
#ifndef LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
#define LOAD_LIBRARY_SEARCH_DEFAULT_DIRS 0x00001000
#endif

typedef HRESULT (WINAPI *SetAppUserModelIdFn)(PCWSTR);
typedef int (*PyMainFn)(int, wchar_t **);

static int file_exists_w(const wchar_t *path) {
    DWORD attrs = GetFileAttributesW(path);
    return (attrs != INVALID_FILE_ATTRIBUTES) && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

static void show_error_box(const wchar_t *msg) {
    MessageBoxW(NULL, msg, L"GameVault Scout", MB_OK | MB_ICONERROR);
}

static void show_win32_error(const wchar_t *prefix, DWORD err_code) {
    wchar_t sys_buf[512] = {0};
    wchar_t full_buf[2048] = {0};
    FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL,
        err_code,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        sys_buf,
        (DWORD)(sizeof(sys_buf) / sizeof(sys_buf[0])),
        NULL
    );
    _snwprintf(
        full_buf,
        (sizeof(full_buf) / sizeof(full_buf[0])) - 1,
        L"%ls\n\nWin32 Error %lu: %ls",
        prefix,
        (unsigned long)err_code,
        sys_buf
    );
    show_error_box(full_buf);
}

static void set_app_user_model_id(void) {
    HMODULE hShell = LoadLibraryW(L"shell32.dll");
    if (!hShell) {
        return;
    }
    SetAppUserModelIdFn fn = (SetAppUserModelIdFn)(void *)GetProcAddress(
        hShell,
        "SetCurrentProcessExplicitAppUserModelID"
    );
    if (fn) {
        fn(L"GameVault.Scout.2");
    }
    FreeLibrary(hShell);
}

static void prepend_to_path(const wchar_t *prefix) {
    DWORD cur_len = GetEnvironmentVariableW(L"PATH", NULL, 0);
    size_t prefix_len = wcslen(prefix);
    size_t total_len = prefix_len + 1 + (cur_len > 0 ? cur_len : 1) + 1;
    wchar_t *new_path = (wchar_t *)calloc(total_len, sizeof(wchar_t));
    if (!new_path) {
        return;
    }
    wcscpy(new_path, prefix);
    if (cur_len > 0) {
        wcscat(new_path, L";");
        GetEnvironmentVariableW(L"PATH", new_path + wcslen(new_path), cur_len);
    }
    SetEnvironmentVariableW(L"PATH", new_path);
    free(new_path);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    (void)hInstance;
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nCmdShow;

    set_app_user_model_id();

    wchar_t exe_path[4096] = {0};
    DWORD path_len = GetModuleFileNameW(NULL, exe_path, (DWORD)(sizeof(exe_path) / sizeof(exe_path[0])));
    if (path_len == 0 || path_len >= 4095) {
        show_error_box(L"Unable to determine executable path.");
        return 1;
    }

    wchar_t app_root[4096] = {0};
    wcsncpy(app_root, exe_path, 4095);
    wchar_t *last_slash = wcsrchr(app_root, L'\\');
    if (!last_slash) {
        last_slash = wcsrchr(app_root, L'/');
    }
    if (!last_slash) {
        show_error_box(L"Invalid executable directory path.");
        return 1;
    }
    *last_slash = L'\0';

    wchar_t runtime_dir[4096] = {0};
    wchar_t dll_path[4096] = {0};
    wchar_t entry_script[4096] = {0};
    wchar_t qt_plugins[4096] = {0};
    wchar_t shiboken_dir[4096] = {0};
    wchar_t pyside_dir[4096] = {0};

    _snwprintf(runtime_dir, 4095, L"%ls\\runtime", app_root);
    _snwprintf(dll_path, 4095, L"%ls\\runtime\\python312.dll", app_root);
    _snwprintf(entry_script, 4095, L"%ls\\app\\launcher_entry.py", app_root);
    _snwprintf(qt_plugins, 4095, L"%ls\\runtime\\Lib\\site-packages\\PySide6\\plugins", app_root);
    _snwprintf(shiboken_dir, 4095, L"%ls\\runtime\\Lib\\site-packages\\shiboken6", app_root);
    _snwprintf(pyside_dir, 4095, L"%ls\\runtime\\Lib\\site-packages\\PySide6", app_root);

    if (!file_exists_w(dll_path)) {
        wchar_t msg[4608] = {0};
        _snwprintf(msg, 4607, L"Embedded Python runtime not found:\n%ls\n\nPlease reinstall GameVault Scout.", dll_path);
        show_error_box(msg);
        return 1;
    }

    if (!file_exists_w(entry_script)) {
        wchar_t msg[4608] = {0};
        _snwprintf(msg, 4607, L"Application entry script not found:\n%ls\n\nPlease reinstall GameVault Scout.", entry_script);
        show_error_box(msg);
        return 1;
    }

    SetEnvironmentVariableW(L"GAMEVAULT_APP_ROOT", app_root);
    SetEnvironmentVariableW(L"GAMEVAULT_EXE_PATH", exe_path);

    if (GetEnvironmentVariableW(L"QT_PLUGIN_PATH", NULL, 0) == 0) {
        SetEnvironmentVariableW(L"QT_PLUGIN_PATH", qt_plugins);
    }

    wchar_t path_prefix[12288] = {0};
    _snwprintf(path_prefix, 12287, L"%ls;%ls;%ls", runtime_dir, shiboken_dir, pyside_dir);
    prepend_to_path(path_prefix);

    HMODULE hPy = LoadLibraryExW(
        dll_path,
        NULL,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
    );
    if (!hPy) {
        SetDllDirectoryW(runtime_dir);
        hPy = LoadLibraryW(dll_path);
    }
    if (!hPy) {
        DWORD err = GetLastError();
        show_win32_error(L"Failed to load embedded Python runtime (python312.dll).", err);
        return 1;
    }

    PyMainFn py_main = (PyMainFn)(void *)GetProcAddress(hPy, "Py_Main");
    if (!py_main) {
        show_error_box(L"Failed to locate Py_Main inside python312.dll.");
        FreeLibrary(hPy);
        return 1;
    }

    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int extra_args = (argv && argc > 1) ? (argc - 1) : 0;
    int py_argc = 3 + extra_args;
    wchar_t **py_argv = (wchar_t **)calloc((size_t)(py_argc + 1), sizeof(wchar_t *));
    if (!py_argv) {
        if (argv) {
            LocalFree(argv);
        }
        FreeLibrary(hPy);
        show_error_box(L"Out of memory initializing launcher arguments.");
        return 1;
    }

    py_argv[0] = exe_path;
    py_argv[1] = L"-I";
    py_argv[2] = entry_script;
    for (int i = 0; i < extra_args; ++i) {
        py_argv[3 + i] = argv[1 + i];
    }
    py_argv[py_argc] = NULL;

    int rc = py_main(py_argc, py_argv);

    free(py_argv);
    if (argv) {
        LocalFree(argv);
    }
    FreeLibrary(hPy);
    return rc;
}
