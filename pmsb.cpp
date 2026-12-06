#ifdef _WIN32_WINNT
#undef _WIN32_WINNT
#endif
#define _WIN32_WINNT 0x0A00
#include <sdkddkver.h>
#undef NTDDI_VERSION
#define NTDDI_VERSION NTDDI_WIN11_GE

#include <windows.h>
#include <processmodel.h>

#include <algorithm>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include "flatbuffers/minireflect.h"
#include "psec/ProcessSecurityEnvironment_generated.h"

namespace {

using CreateEnvironmentFn = decltype(&CreateProcessSecurityEnvironment);
using CloseEnvironmentFn = decltype(&CloseProcessSecurityEnvironment);
using CancelEnvironmentFn = decltype(&CancelProcessSecurityEnvironmentTerminateOnClose);
using IsVersionSupportedFn = decltype(&IsProcessSecurityEnvironmentVersionSupported);
using QuerySupportFn = decltype(&QueryProcessSecurityEnvironmentSupport);
using StartTraceFn = decltype(&StartLearningModeTrace);
using StopTraceFn = decltype(&StopLearningModeTrace);
using CloseTraceFn = decltype(&CloseLearningModeTrace);

struct ProcessModelApi {
    HMODULE module = nullptr;
    CreateEnvironmentFn createEnvironment = nullptr;
    CloseEnvironmentFn closeEnvironment = nullptr;
    IsVersionSupportedFn isVersionSupported = nullptr;
    CancelEnvironmentFn cancelTerminateOnClose = nullptr;
    QuerySupportFn querySupport = nullptr;
    StartTraceFn startTrace = nullptr;
    StopTraceFn stopTrace = nullptr;
    CloseTraceFn closeTrace = nullptr;

    ProcessModelApi() = default;
    ProcessModelApi(const ProcessModelApi&) = delete;
    ProcessModelApi& operator=(const ProcessModelApi&) = delete;
    ~ProcessModelApi() {
        if (module != nullptr) {
            FreeLibrary(module);
        }
    }
};

template <typename Function>
Function LoadFunction(HMODULE module, const char* name) {
    return reinterpret_cast<Function>(GetProcAddress(module, name));
}

bool LoadApi(ProcessModelApi& api) {
    api.module = LoadLibraryExW(L"processmodel.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (api.module == nullptr) {
        std::wcerr << L"Could not load System32\\processmodel.dll (Win32 error "
                   << GetLastError() << L").\n";
        return false;
    }

    api.createEnvironment = LoadFunction<CreateEnvironmentFn>(api.module, "CreateProcessSecurityEnvironment");
    api.closeEnvironment = LoadFunction<CloseEnvironmentFn>(api.module, "CloseProcessSecurityEnvironment");
    api.isVersionSupported =
        LoadFunction<IsVersionSupportedFn>(api.module, "IsProcessSecurityEnvironmentVersionSupported");
    api.cancelTerminateOnClose = LoadFunction<CancelEnvironmentFn>(api.module, "CancelProcessSecurityEnvironmentTerminateOnClose");
    api.querySupport = LoadFunction<QuerySupportFn>(api.module, "QueryProcessSecurityEnvironmentSupport");
    api.startTrace = LoadFunction<StartTraceFn>(api.module, "StartLearningModeTrace");
    api.stopTrace = LoadFunction<StopTraceFn>(api.module, "StopLearningModeTrace");
    api.closeTrace = LoadFunction<CloseTraceFn>(api.module, "CloseLearningModeTrace");
    return true;
}

void PrintUsage() {
    std::wcout
        << L"pmsb - Windows Process Security Environment sandbox\n\n"
        << L"Usage:\n"
        << L"  pmsb help\n"
        << L"  pmsb probe\n"
        << L"  pmsb query [--major N]\n"
        << L"  pmsb inspect <psec-file>\n"
        << L"  pmsb run --spec <psec-file> --version MAJOR.MINOR --require none|fs-deny|network-proxy|both\n"
        << L"           [--etl <output.etl>] -- <executable> [arguments...]\n\n"
        << L"inspect verifies a PSEC file against the vendored schema and prints it decoded.\n"
        << L"run accepts a serialized PSEC FlatBuffer and inherits this process's environment\n"
        << L"and working directory. --version must match the policy format version;\n"
        << L"--require declares required host features. Windows validates the full policy.\n"
        << L"Treat the PSEC file and ETL output path as trusted launcher inputs.\n";
}

bool ParseDword(const std::wstring& text, DWORD& value) {
    if (text.empty()) {
        return false;
    }
    unsigned long parsed = 0;
    for (wchar_t character : text) {
        if (character < L'0' || character > L'9') {
            return false;
        }
        const unsigned long digit = static_cast<unsigned long>(character - L'0');
        if (parsed > (std::numeric_limits<DWORD>::max() - digit) / 10) {
            return false;
        }
        parsed = parsed * 10 + digit;
    }
    value = static_cast<DWORD>(parsed);
    return true;
}

int ReportHresult(const wchar_t* operation, HRESULT result) {
    std::wcerr << operation << L" failed (HRESULT 0x" << std::hex
               << static_cast<unsigned long>(result) << std::dec << L").\n";
    return 1;
}

bool ReadPsecFile(const std::wstring& path, std::vector<BYTE>& bytes) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        std::wcerr << L"Could not open PSEC file.\n";
        return false;
    }

    const std::streamoff fileSize = input.tellg();
    if (fileSize < 0 || static_cast<unsigned long long>(fileSize) >
                            static_cast<unsigned long long>(std::numeric_limits<DWORD>::max())) {
        std::wcerr << L"PSEC file is too large or could not be sized.\n";
        return false;
    }
    if (fileSize < 8) {
        std::wcerr << L"PSEC file is too short to contain a FlatBuffer identifier.\n";
        return false;
    }

    bytes.resize(static_cast<size_t>(fileSize));
    input.seekg(0, std::ios::beg);
    input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!input || input.gcount() != static_cast<std::streamsize>(bytes.size())) {
        std::wcerr << L"Could not read the complete PSEC file.\n";
        return false;
    }
    if (!std::equal(bytes.begin() + 4, bytes.begin() + 8, "PSEC")) {
        std::wcerr << L"File does not contain the PSEC FlatBuffer identifier.\n";
        return false;
    }
    return true;
}

bool QueryFeatureSupport(ProcessModelApi& api, DWORD& bits) {
    if (api.querySupport == nullptr) {
        std::wcerr << L"QueryProcessSecurityEnvironmentSupport is not exported.\n";
        return false;
    }
    PROCESS_SECURITY_ENVIRONMENT_SUPPORT_FLAGS support = PSE_SUPPORT_NONE;
    const HRESULT result = api.querySupport(&support);
    if (FAILED(result)) {
        ReportHresult(L"QueryProcessSecurityEnvironmentSupport", result);
        return false;
    }
    bits = static_cast<DWORD>(support);
    return true;
}

bool CheckVersion(ProcessModelApi& api, DWORD major, DWORD requiredMinor = 0) {
    if (api.isVersionSupported == nullptr) {
        std::wcerr << L"IsProcessSecurityEnvironmentVersionSupported is not exported.\n";
        return false;
    }
    BOOLEAN available = FALSE;
    DWORD minor = 0;
    const HRESULT result = api.isVersionSupported(major, &available, &minor);
    if (FAILED(result)) {
        ReportHresult(L"IsProcessSecurityEnvironmentVersionSupported", result);
        return false;
    }
    std::wcout << L"PSEC major " << major << L": "
               << (available ? L"available" : L"unavailable");
    if (available) {
        std::wcout << L", highest supported minor " << minor;
    }
    std::wcout << L".\n";
    if (available && minor < requiredMinor) {
        std::wcerr << L"Host PSEC minor is below the version required by this policy.\n";
        return false;
    }
    return available != FALSE;
}

int Probe() {
    ProcessModelApi api;
    if (!LoadApi(api)) {
        return 1;
    }
    struct ExportCheck {
        const wchar_t* name;
        bool present;
    };
    const ExportCheck checks[] = {
        {L"CreateProcessSecurityEnvironment", api.createEnvironment != nullptr},
        {L"CloseProcessSecurityEnvironment", api.closeEnvironment != nullptr},
        {L"IsProcessSecurityEnvironmentVersionSupported", api.isVersionSupported != nullptr},
        {L"CancelProcessSecurityEnvironmentTerminateOnClose", api.cancelTerminateOnClose != nullptr},
        {L"QueryProcessSecurityEnvironmentSupport", api.querySupport != nullptr},
        {L"StartLearningModeTrace", api.startTrace != nullptr},
        {L"StopLearningModeTrace", api.stopTrace != nullptr},
        {L"CloseLearningModeTrace", api.closeTrace != nullptr},
    };
    bool allPresent = true;
    for (const ExportCheck& check : checks) {
        std::wcout << (check.present ? L"[present] " : L"[missing] ") << check.name << L"\n";
        allPresent = allPresent && check.present;
    }
    std::wcout << L"Export presence does not guarantee that a policy or call will succeed.\n";
    return allPresent ? 0 : 1;
}

int Query(DWORD major) {
    ProcessModelApi api;
    if (!LoadApi(api)) {
        return 1;
    }
    const bool versionAvailable = CheckVersion(api, major);
    DWORD bits = 0;
    if (!QueryFeatureSupport(api, bits)) {
        return 1;
    }
    std::wcout << L"Policy support: fs-deny="
               << ((bits & PSE_SUPPORT_FS_DENY) ? L"yes" : L"no")
               << L", network-proxy="
               << ((bits & PSE_SUPPORT_NETWORK_PROXY) ? L"yes" : L"no")
               << L" (mask 0x" << std::hex << bits << std::dec << L").\n";
    return versionAvailable ? 0 : 1;
}

int Inspect(const std::wstring& path) {
    std::vector<BYTE> bytes;
    if (!ReadPsecFile(path, bytes)) {
        return 1;
    }

    namespace psec = ProcessSecurityEnvironmentLayout;
    flatbuffers::Verifier verifier(bytes.data(), bytes.size());
    if (!psec::VerifyProcessSecurityEnvironmentBuffer(verifier)) {
        std::wcerr << L"PSEC FlatBuffer failed structural verification against the vendored schema.\n";
        return 1;
    }
    const psec::ProcessSecurityEnvironment* spec = psec::GetProcessSecurityEnvironment(bytes.data());
    std::wcout << L"PSEC FlatBuffer verified; size " << bytes.size() << L" bytes, policy version "
               << spec->version()->major() << L"." << spec->version()->minor() << L".\n"
               << L"Fields not stored in the buffer (unset or equal to the schema default) are not shown.\n"
               << L"Fields newer than the vendored schema are not shown; Windows validates the policy.\n";
    std::wcout.flush();
    std::cout << flatbuffers::FlatBufferToString(bytes.data(), psec::ProcessSecurityEnvironmentTypeTable(),
                                                 /*multi_line=*/true, /*vector_delimited=*/true,
                                                 /*indent=*/"  ", /*quotes=*/true)
              << "\n";
    return 0;
}

std::wstring QuoteArgument(const std::wstring& argument) {
    if (argument.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        return argument;
    }

    std::wstring quoted = L"\"";
    size_t backslashes = 0;
    for (wchar_t character : argument) {
        if (character == L'\\') {
            ++backslashes;
        } else if (character == L'\"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(character);
            backslashes = 0;
        } else {
            quoted.append(backslashes, L'\\');
            backslashes = 0;
            quoted.push_back(character);
        }
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'\"');
    return quoted;
}

bool HasRequiredFeatures(const std::wstring& requirement, DWORD bits) {
    DWORD required = 0;
    if (requirement == L"none") {
        required = 0;
    } else if (requirement == L"fs-deny") {
        required = PSE_SUPPORT_FS_DENY;
    } else if (requirement == L"network-proxy") {
        required = PSE_SUPPORT_NETWORK_PROXY;
    } else if (requirement == L"both") {
        required = PSE_SUPPORT_FS_DENY | PSE_SUPPORT_NETWORK_PROXY;
    } else {
        std::wcerr << L"--require must be none, fs-deny, network-proxy, or both.\n";
        return false;
    }
    if ((bits & required) != required) {
        std::wcerr << L"The host does not support all features required by this run.\n";
        return false;
    }
    return true;
}

class ProcThreadAttributeList {
public:
    ProcThreadAttributeList() {
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size_);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            return;
        }
        storage_.resize(size_);
        list_ = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
        initialized_ = InitializeProcThreadAttributeList(list_, 1, 0, &size_) != FALSE;
    }

    ~ProcThreadAttributeList() {
        if (initialized_) {
            DeleteProcThreadAttributeList(list_);
        }
    }

    ProcThreadAttributeList(const ProcThreadAttributeList&) = delete;
    ProcThreadAttributeList& operator=(const ProcThreadAttributeList&) = delete;

    bool IsInitialized() const { return initialized_; }
    LPPROC_THREAD_ATTRIBUTE_LIST Get() const { return list_; }

private:
    SIZE_T size_ = 0;
    std::vector<BYTE> storage_;
    LPPROC_THREAD_ATTRIBUTE_LIST list_ = nullptr;
    bool initialized_ = false;
};

class ProcessHandle {
public:
    explicit ProcessHandle(HANDLE value = nullptr) : value_(value) {}
    ~ProcessHandle() {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE) {
            CloseHandle(value_);
        }
    }
    ProcessHandle(const ProcessHandle&) = delete;
    ProcessHandle& operator=(const ProcessHandle&) = delete;
    HANDLE Get() const { return value_; }

private:
    HANDLE value_;
};

int Run(ProcessModelApi& api, const std::wstring& specPath, DWORD major, DWORD minor,
        const std::wstring& requirement, const std::wstring& etlPath,
        const std::vector<std::wstring>& command) {
    if (command.empty()) {
        std::wcerr << L"Missing executable after --.\n";
        return 2;
    }
    if (api.createEnvironment == nullptr || api.closeEnvironment == nullptr) {
        std::wcerr << L"Required process security environment exports are missing.\n";
        return 1;
    }
    if (!CheckVersion(api, major, minor)) {
        return 1;
    }

    DWORD supportBits = 0;
    if (!QueryFeatureSupport(api, supportBits) ||
        !HasRequiredFeatures(requirement, supportBits)) {
        return 1;
    }

    std::vector<BYTE> specification;
    if (!ReadPsecFile(specPath, specification)) {
        return 1;
    }

    HPROCESS_SECURITY_ENVIRONMENT environment = nullptr;
    HRESULT result = api.createEnvironment(
        specification.data(), static_cast<DWORD>(specification.size()),
        PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE, &environment);
    if (FAILED(result)) {
        return ReportHresult(L"CreateProcessSecurityEnvironment", result);
    }

    HLEARNINGMODE_TRACE trace = nullptr;
    if (!etlPath.empty()) {
        if (api.startTrace == nullptr || api.stopTrace == nullptr || api.closeTrace == nullptr) {
            api.closeEnvironment(environment);
            std::wcerr << L"Learning Mode trace exports are missing.\n";
            return 1;
        }
        result = api.startTrace(environment, &trace);
        if (FAILED(result)) {
            api.closeEnvironment(environment);
            return ReportHresult(L"StartLearningModeTrace", result);
        }
    }

    ProcThreadAttributeList attributes;
    if (!attributes.IsInitialized()) {
        const DWORD error = GetLastError();
        if (trace != nullptr) {
            api.closeTrace(trace);
        }
        api.closeEnvironment(environment);
        std::wcerr << L"Could not initialize process attribute list (Win32 error "
                   << error << L").\n";
        return 1;
    }
    if (!UpdateProcThreadAttribute(attributes.Get(), 0, PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT,
                                   &environment, sizeof(environment), nullptr, nullptr)) {
        const DWORD error = GetLastError();
        if (trace != nullptr) {
            api.closeTrace(trace);
        }
        api.closeEnvironment(environment);
        std::wcerr << L"Could not attach security environment (Win32 error " << error << L").\n";
        return 1;
    }

    std::wstring commandLine = QuoteArgument(command.front());
    for (size_t index = 1; index < command.size(); ++index) {
        commandLine.push_back(L' ');
        commandLine.append(QuoteArgument(command[index]));
    }
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOEXW startup = {};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes.Get();
    PROCESS_INFORMATION processInfo = {};
    const BOOL created = CreateProcessW(command.front().c_str(), mutableCommand.data(),
                                        nullptr, nullptr, FALSE,
                                        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                                        nullptr, nullptr, &startup.StartupInfo, &processInfo);
    if (!created) {
        const DWORD error = GetLastError();
        if (trace != nullptr) {
            api.closeTrace(trace);
        }
        api.closeEnvironment(environment);
        std::wcerr << L"CreateProcessW failed (Win32 error " << error << L").\n";
        return 1;
    }

    ProcessHandle process(processInfo.hProcess);
    ProcessHandle thread(processInfo.hThread);
    const DWORD waitResult = WaitForSingleObject(process.Get(), INFINITE);
    DWORD exitCode = 0;
    bool workloadSucceeded = waitResult == WAIT_OBJECT_0;
    if (!workloadSucceeded) {
        std::wcerr << L"WaitForSingleObject failed (result " << waitResult
                   << L", Win32 error " << GetLastError() << L").\n";
    } else if (!GetExitCodeProcess(process.Get(), &exitCode)) {
        workloadSucceeded = false;
        std::wcerr << L"GetExitCodeProcess failed (Win32 error " << GetLastError() << L").\n";
    }

    bool traceSucceeded = true;
    if (trace != nullptr) {
        if (workloadSucceeded) {
            result = api.stopTrace(trace, etlPath.c_str());
            if (FAILED(result)) {
                ReportHresult(L"StopLearningModeTrace", result);
                traceSucceeded = false;
            }
        }
        api.closeTrace(trace);
    }
    api.closeEnvironment(environment);

    if (!workloadSucceeded || !traceSucceeded) {
        return 1;
    }
    std::wcout << L"Child exited with code " << exitCode << L".\n";
    return static_cast<int>(exitCode);
}

int ParseRunArguments(int argc, wchar_t** argv, int firstArgument) {
    std::wstring specPath;
    std::wstring etlPath;
    std::wstring requirement = L"none";
    DWORD major = 1;
    DWORD minor = 0;
    bool versionSpecified = false;
    bool requirementSpecified = false;
    bool separatorFound = false;
    std::vector<std::wstring> command;

    for (int index = firstArgument; index < argc; ++index) {
        const std::wstring argument = argv[index];
        if (separatorFound) {
            command.push_back(argument);
        } else if (argument == L"--") {
            separatorFound = true;
        } else if (argument == L"--spec" && index + 1 < argc) {
            specPath = argv[++index];
        } else if (argument == L"--etl" && index + 1 < argc) {
            etlPath = argv[++index];
        } else if (argument == L"--version" && index + 1 < argc) {
            const std::wstring version = argv[++index];
            const size_t separator = version.find(L'.');
            if (separator == std::wstring::npos ||
                !ParseDword(version.substr(0, separator), major) ||
                !ParseDword(version.substr(separator + 1), minor)) {
                std::wcerr << L"--version must be MAJOR.MINOR.\n";
                return 2;
            }
            versionSpecified = true;
        } else if (argument == L"--require" && index + 1 < argc) {
            requirement = argv[++index];
            requirementSpecified = true;
        } else {
            std::wcerr << L"Unexpected or incomplete run option: " << argument << L"\n";
            return 2;
        }
    }
    if (!separatorFound || specPath.empty() || !versionSpecified || !requirementSpecified) {
        std::wcerr << L"run requires --spec, --version, --require, and -- <executable>.\n";
        return 2;
    }

    ProcessModelApi api;
    if (!LoadApi(api)) {
        return 1;
    }
    return Run(api, specPath, major, minor, requirement, etlPath, command);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2 || std::wstring(argv[1]) == L"help" || std::wstring(argv[1]) == L"--help") {
        PrintUsage();
        return argc < 2 ? 2 : 0;
    }

    const std::wstring command = argv[1];
    if (command == L"probe") {
        return Probe();
    }
    if (command == L"query") {
        DWORD major = 1;
        if (argc == 4 && std::wstring(argv[2]) == L"--major") {
            if (!ParseDword(argv[3], major)) {
                std::wcerr << L"--major must be a non-negative integer.\n";
                return 2;
            }
            return Query(major);
        }
        if (argc != 2) {
            std::wcerr << L"Usage: pmsb query [--major N]\n";
            return 2;
        }
        return Query(major);
    }
    if (command == L"inspect") {
        if (argc != 3) {
            std::wcerr << L"Usage: pmsb inspect <psec-file>\n";
            return 2;
        }
        return Inspect(argv[2]);
    }
    if (command == L"run") {
        return ParseRunArguments(argc, argv, 2);
    }

    std::wcerr << L"Unknown command: " << command << L"\n";
    PrintUsage();
    return 2;
}
