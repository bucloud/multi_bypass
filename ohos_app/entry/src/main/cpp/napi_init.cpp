#include "napi/native_api.h"
#include <dlfcn.h>
#include <string>
#include <cstring>

typedef char* (*fn_start_t)(int32_t, const char*, const char*, int32_t, uintptr_t, uintptr_t);
typedef void (*fn_void_t)();
typedef char* (*fn_str_str_t)(const char*);
typedef char* (*fn_ret_str_t)();
typedef void (*fn_free_t)(char*);

static void* g_handle = nullptr;
static fn_start_t g_start = nullptr;
static fn_void_t g_stop = nullptr;
static fn_str_str_t g_test = nullptr;
static fn_ret_str_t g_stats = nullptr;
static fn_ret_str_t g_logs = nullptr;
static fn_void_t g_clear_logs = nullptr;
static fn_ret_str_t g_netinfo = nullptr;
static fn_str_str_t g_rank = nullptr;
static fn_void_t g_reset_penalties = nullptr;
static fn_free_t g_free = nullptr;

static bool EnsureLoaded() {
    if (g_handle) return true;
    g_handle = dlopen("libvpncore.so", RTLD_NOW);
    if (!g_handle) return false;
    g_start = (fn_start_t)dlsym(g_handle, "StartOhosVPN");
    g_stop = (fn_void_t)dlsym(g_handle, "StopOhosVPN");
    g_test = (fn_str_str_t)dlsym(g_handle, "TestOhosNode");
    g_stats = (fn_ret_str_t)dlsym(g_handle, "GetOhosStatsJSON");
    g_logs = (fn_ret_str_t)dlsym(g_handle, "GetOhosLogs");
    g_clear_logs = (fn_void_t)dlsym(g_handle, "ClearOhosLogs");
    g_netinfo = (fn_ret_str_t)dlsym(g_handle, "GetOhosNetworkInfoJSON");
    g_rank = (fn_str_str_t)dlsym(g_handle, "RankOhosNodesJSON");
    g_reset_penalties = (fn_void_t)dlsym(g_handle, "ResetOhosPenalties");
    g_free = (fn_free_t)dlsym(g_handle, "FreeCString");
    return g_start != nullptr;
}

static std::string GetStrArg(napi_env env, napi_value val) {
    size_t len = 0;
    napi_get_value_string_utf8(env, val, nullptr, 0, &len);
    std::string out(len, '\0');
    napi_get_value_string_utf8(env, val, &out[0], len + 1, &len);
    return out;
}

static napi_value WrapCStr(napi_env env, char* s) {
    napi_value res;
    napi_create_string_utf8(env, s ? s : "", NAPI_AUTO_LENGTH, &res);
    if (s && g_free) g_free(s);
    return res;
}

static napi_value StartVpn(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value args[4];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (!EnsureLoaded() || argc < 4) return WrapCStr(env, nullptr);
    int32_t fd = -1, mode = 0;
    napi_get_value_int32(env, args[0], &fd);
    std::string nodeJson = GetStrArg(env, args[1]);
    std::string wlJson = GetStrArg(env, args[2]);
    napi_get_value_int32(env, args[3], &mode);
    return WrapCStr(env, g_start(fd, nodeJson.c_str(), wlJson.c_str(), mode, 0, 0));
}

static napi_value StopVpn(napi_env env, napi_callback_info info) {
    if (EnsureLoaded() && g_stop) g_stop();
    napi_value u;
    napi_get_undefined(env, &u);
    return u;
}

static napi_value TestNode(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (!EnsureLoaded() || !g_test) return WrapCStr(env, nullptr);
    std::string nj = GetStrArg(env, args[0]);
    return WrapCStr(env, g_test(nj.c_str()));
}

static napi_value GetStats(napi_env env, napi_callback_info info) {
    if (!EnsureLoaded() || !g_stats) return WrapCStr(env, nullptr);
    return WrapCStr(env, g_stats());
}

static napi_value GetLogs(napi_env env, napi_callback_info info) {
    if (!EnsureLoaded() || !g_logs) return WrapCStr(env, nullptr);
    return WrapCStr(env, g_logs());
}

static napi_value ClearLogs(napi_env env, napi_callback_info info) {
    if (EnsureLoaded() && g_clear_logs) g_clear_logs();
    napi_value u;
    napi_get_undefined(env, &u);
    return u;
}

static napi_value GetNetworkInfo(napi_env env, napi_callback_info info) {
    if (!EnsureLoaded() || !g_netinfo) return WrapCStr(env, nullptr);
    return WrapCStr(env, g_netinfo());
}

static napi_value RankNodes(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (!EnsureLoaded() || !g_rank) return WrapCStr(env, nullptr);
    std::string nj = GetStrArg(env, args[0]);
    return WrapCStr(env, g_rank(nj.c_str()));
}

static napi_value ResetPenalties(napi_env env, napi_callback_info info) {
    if (EnsureLoaded() && g_reset_penalties) g_reset_penalties();
    napi_value u;
    napi_get_undefined(env, &u);
    return u;
}

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor desc[] = {
        {"startVpn", nullptr, StartVpn, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"stopVpn", nullptr, StopVpn, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"testNode", nullptr, TestNode, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"getStats", nullptr, GetStats, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"getLogs", nullptr, GetLogs, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"clearLogs", nullptr, ClearLogs, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"getNetworkInfo", nullptr, GetNetworkInfo, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"rankNodes", nullptr, RankNodes, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"resetPenalties", nullptr, ResetPenalties, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}
EXTERN_C_END

static napi_module demoModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = Init,
    .nm_modname = "vpncore_napi",
    .nm_priv = nullptr,
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void RegisterVpncoreModule(void) {
    napi_module_register(&demoModule);
}
