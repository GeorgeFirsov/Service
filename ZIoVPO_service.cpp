#include "ZIoVPO_service.h"
#include "ServiceControlRpc_h.h"

#include <WtsApi32.h>
#include <UserEnv.h>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Userenv.lib")
#pragma comment(lib, "Wtsapi32.lib")

SERVICE_STATUS g_ServiceStatus = {};
SERVICE_STATUS_HANDLE g_StatusHandle = nullptr;
HANDLE g_StopEvent = nullptr;

namespace
{
    constexpr wchar_t kServiceName[] = L"ZIoVPO_service";
    constexpr wchar_t kRpcProtocolSequence[] = L"ncalrpc";
    constexpr wchar_t kRpcEndpoint[] = L"ZIoVPO_ServiceControl";
    constexpr wchar_t kApplicationExecutableName[] = L"Application.exe";
    constexpr wchar_t kApplicationPathFile[] = L"%PUBLIC%\\Documents\\ZIoVPO_ApplicationPath.txt";

    struct TrackedProcess
    {
        DWORD sessionId = 0;
        DWORD processId = 0;
        HANDLE processHandle = nullptr;
    };

    std::mutex g_TrackedProcessesMutex;
    std::vector<TrackedProcess> g_TrackedProcesses;
    volatile LONG g_StopRequested = 0;

    std::wstring ExpandPath(const wchar_t* value)
    {
        DWORD required = ExpandEnvironmentStringsW(value, nullptr, 0);
        if (required == 0)
        {
            return L"";
        }

        std::wstring expanded(required, L'\0');
        ExpandEnvironmentStringsW(value, expanded.data(), required);

        while (!expanded.empty() && expanded.back() == L'\0')
        {
            expanded.pop_back();
        }

        return expanded;
    }

    bool FileExists(const std::wstring& path)
    {
        const DWORD attributes = GetFileAttributesW(path.c_str());
        return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
    }

    std::wstring GetDirectoryFromPath(const std::wstring& path)
    {
        const size_t position = path.find_last_of(L"\\/");
        if (position == std::wstring::npos)
        {
            return L"";
        }

        return path.substr(0, position);
    }

    std::wstring GetModuleDirectory()
    {
        wchar_t modulePath[MAX_PATH] = {};
        if (GetModuleFileNameW(nullptr, modulePath, MAX_PATH) == 0)
        {
            return L"";
        }

        return GetDirectoryFromPath(modulePath);
    }

    std::wstring ReadSavedApplicationPath()
    {
        const std::wstring configPath = ExpandPath(kApplicationPathFile);
        if (configPath.empty())
        {
            return L"";
        }

        std::wifstream file(configPath);
        if (!file.is_open())
        {
            return L"";
        }

        std::wstring path;
        std::getline(file, path);
        return path;
    }

    std::wstring GetApplicationPath()
    {
        const std::wstring serviceDirectory = GetModuleDirectory();
        if (!serviceDirectory.empty())
        {
            const std::wstring localCandidate = serviceDirectory + L"\\" + kApplicationExecutableName;
            if (FileExists(localCandidate))
            {
                return localCandidate;
            }
        }

        const std::wstring savedPath = ReadSavedApplicationPath();
        if (FileExists(savedPath))
        {
            return savedPath;
        }

        return L"";
    }

    bool IsProcessRunning(HANDLE processHandle)
    {
        if (processHandle == nullptr)
        {
            return false;
        }

        return WaitForSingleObject(processHandle, 0) == WAIT_TIMEOUT;
    }

    void CleanupTrackedProcesses()
    {
        std::lock_guard<std::mutex> lock(g_TrackedProcessesMutex);

        std::vector<TrackedProcess> aliveProcesses;
        aliveProcesses.reserve(g_TrackedProcesses.size());

        for (TrackedProcess& trackedProcess : g_TrackedProcesses)
        {
            if (IsProcessRunning(trackedProcess.processHandle))
            {
                aliveProcesses.push_back(trackedProcess);
            }
            else if (trackedProcess.processHandle != nullptr)
            {
                CloseHandle(trackedProcess.processHandle);
            }
        }

        g_TrackedProcesses.swap(aliveProcesses);
    }

    bool IsSessionAlreadyLaunched(DWORD sessionId)
    {
        std::lock_guard<std::mutex> lock(g_TrackedProcessesMutex);

        for (const TrackedProcess& trackedProcess : g_TrackedProcesses)
        {
            if (trackedProcess.sessionId == sessionId && IsProcessRunning(trackedProcess.processHandle))
            {
                return true;
            }
        }

        return false;
    }

    void TrackProcess(DWORD sessionId, HANDLE processHandle, DWORD processId)
    {
        std::lock_guard<std::mutex> lock(g_TrackedProcessesMutex);
        g_TrackedProcesses.push_back({ sessionId, processId, processHandle });
    }

    void TerminateAllLaunchedApplications()
    {
        std::vector<TrackedProcess> processesToStop;

        {
            std::lock_guard<std::mutex> lock(g_TrackedProcessesMutex);
            processesToStop.swap(g_TrackedProcesses);
        }

        for (TrackedProcess& trackedProcess : processesToStop)
        {
            if (trackedProcess.processHandle == nullptr)
            {
                continue;
            }

            if (IsProcessRunning(trackedProcess.processHandle))
            {
                TerminateProcess(trackedProcess.processHandle, 0);
                WaitForSingleObject(trackedProcess.processHandle, 5000);
            }

            CloseHandle(trackedProcess.processHandle);
            trackedProcess.processHandle = nullptr;
        }
    }

    bool LaunchInSession(DWORD sessionId)
    {
        if (sessionId == 0)
        {
            return false;
        }

        CleanupTrackedProcesses();

        if (IsSessionAlreadyLaunched(sessionId))
        {
            return true;
        }

        const std::wstring applicationPath = GetApplicationPath();
        if (applicationPath.empty())
        {
            return false;
        }

        HANDLE userToken = nullptr;
        if (!WTSQueryUserToken(sessionId, &userToken))
        {
            return false;
        }

        HANDLE primaryToken = nullptr;
        if (!DuplicateTokenEx(
            userToken,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
            nullptr,
            SecurityImpersonation,
            TokenPrimary,
            &primaryToken))
        {
            CloseHandle(userToken);
            return false;
        }

        LPVOID environment = nullptr;
        CreateEnvironmentBlock(&environment, primaryToken, FALSE);

        std::wstring commandLine = L"\"" + applicationPath + L"\" --service-child --hidden";
        std::vector<wchar_t> commandBuffer(commandLine.begin(), commandLine.end());
        commandBuffer.push_back(L'\0');

        STARTUPINFOW startupInfo = {};
        startupInfo.cb = sizeof(startupInfo);
        startupInfo.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
        startupInfo.dwFlags = STARTF_USESHOWWINDOW;
        startupInfo.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION processInformation = {};
        const std::wstring currentDirectory = GetDirectoryFromPath(applicationPath);

        const bool success = CreateProcessAsUserW(
            primaryToken,
            applicationPath.c_str(),
            commandBuffer.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_UNICODE_ENVIRONMENT,
            environment,
            currentDirectory.empty() ? nullptr : currentDirectory.c_str(),
            &startupInfo,
            &processInformation) != FALSE;

        if (environment != nullptr)
        {
            DestroyEnvironmentBlock(environment);
        }

        CloseHandle(primaryToken);
        CloseHandle(userToken);

        if (!success)
        {
            return false;
        }

        CloseHandle(processInformation.hThread);
        TrackProcess(sessionId, processInformation.hProcess, processInformation.dwProcessId);
        return true;
    }

    void LaunchForAllSessions()
    {
        PWTS_SESSION_INFO sessionInfo = nullptr;
        DWORD sessionCount = 0;

        if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessionInfo, &sessionCount))
        {
            return;
        }

        for (DWORD index = 0; index < sessionCount; ++index)
        {
            LaunchInSession(sessionInfo[index].SessionId);
        }

        WTSFreeMemory(sessionInfo);
    }

    RPC_STATUS StartRpcServer()
    {
        RPC_STATUS status = RpcServerUseProtseqEpW(
            reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(kRpcProtocolSequence)),
            RPC_C_PROTSEQ_MAX_REQS_DEFAULT,
            reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(kRpcEndpoint)),
            nullptr);

        if (status != RPC_S_OK && status != RPC_S_DUPLICATE_ENDPOINT)
        {
            return status;
        }

        status = RpcServerRegisterIf2(
            ServiceControlRpc_v1_0_s_ifspec,
            nullptr,
            nullptr,
            RPC_IF_ALLOW_LOCAL_ONLY,
            RPC_C_LISTEN_MAX_CALLS_DEFAULT,
            static_cast<unsigned int>(-1),
            nullptr);

        if (status != RPC_S_OK && status != RPC_S_TYPE_ALREADY_REGISTERED)
        {
            return status;
        }

        return RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, TRUE);
    }

    void StopRpcServer()
    {
        RpcMgmtStopServerListening(nullptr);
        RpcMgmtWaitServerListen();
        RpcServerUnregisterIf(ServiceControlRpc_v1_0_s_ifspec, nullptr, FALSE);
    }

    DWORD WINAPI StopWorker(LPVOID)
    {
        if (InterlockedCompareExchange(&g_StopRequested, 1, 0) != 0)
        {
            return 0;
        }

        SetServiceStatusState(SERVICE_STOP_PENDING, NO_ERROR, 30000);

        if (g_StopEvent != nullptr)
        {
            SetEvent(g_StopEvent);
        }

        RpcMgmtStopServerListening(nullptr);
        return 0;
    }

    void QueueServiceStop()
    {
        HANDLE threadHandle = CreateThread(nullptr, 0, StopWorker, nullptr, 0, nullptr);
        if (threadHandle != nullptr)
        {
            CloseHandle(threadHandle);
        }
    }
}

void* __RPC_USER MIDL_user_allocate(size_t size)
{
    return malloc(size);
}

void __RPC_USER MIDL_user_free(void* pointer)
{
    free(pointer);
}

void SetServiceStatusState(DWORD currentState, DWORD win32ExitCode, DWORD waitHint)
{
    g_ServiceStatus.dwCurrentState = currentState;
    g_ServiceStatus.dwWin32ExitCode = win32ExitCode;
    g_ServiceStatus.dwWaitHint = waitHint;

    if (currentState == SERVICE_START_PENDING || currentState == SERVICE_STOP_PENDING)
    {
        g_ServiceStatus.dwControlsAccepted = 0;
    }
    else if (currentState == SERVICE_RUNNING)
    {
        g_ServiceStatus.dwControlsAccepted = SERVICE_ACCEPT_SESSIONCHANGE;
    }
    else
    {
        g_ServiceStatus.dwControlsAccepted = 0;
    }

    SetServiceStatus(g_StatusHandle, &g_ServiceStatus);
}

DWORD WINAPI ServiceHandler(DWORD control, DWORD eventType, LPVOID eventData, LPVOID context)
{
    UNREFERENCED_PARAMETER(context);

    if (control == SERVICE_CONTROL_SESSIONCHANGE && eventType == WTS_SESSION_LOGON)
    {
        const auto* notification = static_cast<WTSSESSION_NOTIFICATION*>(eventData);
        if (notification != nullptr)
        {
            LaunchInSession(notification->dwSessionId);
        }
    }

    return NO_ERROR;
}

void RpcStopService(handle_t bindingHandle)
{
    UNREFERENCED_PARAMETER(bindingHandle);
    QueueServiceStop();
}

void WINAPI ServiceMain(DWORD argc, LPWSTR* argv)
{
    UNREFERENCED_PARAMETER(argc);
    UNREFERENCED_PARAMETER(argv);

    g_StatusHandle = RegisterServiceCtrlHandlerExW(const_cast<LPWSTR>(kServiceName), ServiceHandler, nullptr);
    if (g_StatusHandle == nullptr)
    {
        return;
    }

    ZeroMemory(&g_ServiceStatus, sizeof(g_ServiceStatus));
    g_ServiceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ServiceStatus.dwServiceSpecificExitCode = 0;

    SetServiceStatusState(SERVICE_START_PENDING, NO_ERROR, 30000);

    g_StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_StopEvent == nullptr)
    {
        SetServiceStatusState(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    const RPC_STATUS rpcStatus = StartRpcServer();
    if (rpcStatus != RPC_S_OK && rpcStatus != RPC_S_ALREADY_LISTENING)
    {
        CloseHandle(g_StopEvent);
        g_StopEvent = nullptr;
        SetServiceStatusState(SERVICE_STOPPED, rpcStatus, 0);
        return;
    }

    SetServiceStatusState(SERVICE_RUNNING, NO_ERROR, 0);
    LaunchForAllSessions();

    WaitForSingleObject(g_StopEvent, INFINITE);

    SetServiceStatusState(SERVICE_STOP_PENDING, NO_ERROR, 30000);
    TerminateAllLaunchedApplications();
    StopRpcServer();

    CloseHandle(g_StopEvent);
    g_StopEvent = nullptr;

    SetServiceStatusState(SERVICE_STOPPED, NO_ERROR, 0);
}

int wmain()
{
    SERVICE_TABLE_ENTRYW serviceTable[] =
    {
        { const_cast<LPWSTR>(kServiceName), ServiceMain },
        { nullptr, nullptr }
    };

    if (!StartServiceCtrlDispatcherW(serviceTable))
    {
        return static_cast<int>(GetLastError());
    }

    return 0;
}
