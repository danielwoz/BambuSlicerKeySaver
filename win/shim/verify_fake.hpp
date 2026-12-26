#pragma once

// Verification shim for the Windows port of BambuSlicerKeySaver.
//
// bambu_networking.dll runs Authenticode / identity checks on the host process
// (the .exe and the "BambuStudio.dll" it expects to be loaded by) before it
// will operate. This shim hooks those Windows APIs and returns success for the
// plugin's own trust queries, so the plugin loads and operates without a
// separate signed host install.
//
// install_verify_fake() must be called BEFORE LoadLibrary of the plugin so the
// hooks are live when the plugin initializes. It is idempotent.
//
// Every intercepted call is logged (to stderr and, if BBL_SHIM_LOG is set, to
// that file) so a run records which checks the plugin performs.

namespace bbl {

void install_verify_fake();

// Optional diagnostic callback invoked from the NtCreateThreadEx hook for
// threads created by the plugin. When set, the hook creates plugin threads
// suspended so the callback can inspect them before resuming.
using PluginThreadCreatedFn = void (*)(void* hThread, unsigned long tid);
// Install the NtCreateThreadEx hook on demand (for minimal hook sets where it
// is not installed during plugin startup). Idempotent.
bool install_thread_creation_hook();
void set_plugin_thread_created_callback(PluginThreadCreatedFn fn);
void set_plugin_thread_suspend_hook(bool enable);
void set_plugin_thread_max_hold(int max_hold);
long long plugin_thread_created_count();

}  // namespace bbl
