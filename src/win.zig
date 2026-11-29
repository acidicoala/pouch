//! The Windows surface of pouch, one namespace over the topic modules in `win/`.
//!
//! Name mangling is portable. The rest calls Win32 and dispatches through each module's
//! `impl`: real on Windows, an `Unsupported` stub elsewhere so the Linux CI targets still
//! compile.

const mangle = @import("win/mangle.zig");
const module = @import("win/module.zig");
const process = @import("win/process.zig");
const registry = @import("win/registry.zig");
const system_proxy = @import("win/system_proxy.zig");

pub const Error = error{ OutOfMemory, InvalidUtf8, RegistryFailed, Unsupported };

pub const stdcallArgBytes = mangle.stdcallArgBytes;
pub const msvcStdcallMangle = mangle.msvcStdcallMangle;
pub const mangleStdcall = mangle.mangleStdcall;

pub const Hive = registry.Hive;
pub const registryReadString = registry.registryReadString;
pub const registryWriteString = registry.registryWriteString;
pub const registryDeleteValue = registry.registryDeleteValue;
pub const registryDeleteKey = registry.registryDeleteKey;

pub const isDebuggerPresent = process.isDebuggerPresent;
pub const currentProcessId = process.currentProcessId;
pub const isWine = process.isWine;
pub const large_stack_bytes = process.large_stack_bytes;
pub const onLargeStack = process.onLargeStack;
pub const currentProcess = process.currentProcess;
pub const createDetachedProcess = process.createDetachedProcess;
pub const systemDirectory = process.systemDirectory;
pub const MemoryInfo = process.MemoryInfo;
pub const virtualQuery = process.virtualQuery;

pub const dll_notification = module.dll_notification;
pub const getProcAddress = module.getProcAddress;
pub const getModuleHandle = module.getModuleHandle;
pub const moduleProc = module.moduleProc;
pub const exeHandle = module.exeHandle;
pub const moduleFileName = module.moduleFileName;
pub const versionInfoString = module.versionInfoString;
pub const moduleVersion = module.moduleVersion;
pub const moduleManifest = module.moduleManifest;
pub const duplicateModules = module.duplicateModules;
pub const RuntimeFunction = module.RuntimeFunction;
pub const lookupFunctionEntry = module.lookupFunctionEntry;
pub const LoadedModule = module.LoadedModule;
pub const iterateModules = module.iterateModules;
pub const moduleContaining = module.moduleContaining;

pub const SystemDll = system_proxy.SystemDll;
pub const Duplicate = system_proxy.Duplicate;
pub const default_forward_dir = system_proxy.default_forward_dir;
pub const findDuplicate = system_proxy.findDuplicate;
pub const writeDef = system_proxy.writeDef;
pub const posingAs = system_proxy.posingAs;
pub const default_proxy_dlls = system_proxy.default_proxy_dlls;
pub const proxy_version = system_proxy.version;
pub const proxy_dinput8 = system_proxy.dinput8;
pub const proxy_dxgi = system_proxy.dxgi;
pub const proxy_winhttp = system_proxy.winhttp;
pub const proxy_winmm = system_proxy.winmm;

test {
    _ = mangle;
    _ = module;
    _ = process;
    _ = registry;
    _ = system_proxy;
}
