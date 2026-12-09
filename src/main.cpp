// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include "hook_args.h"
#include "syslang_log.h"

/* Compiler-generated aggregate copies must not pull in an SDK runtime. */
extern "C" void *memcpy(void *destination, const void *source, size_t size)
{
  auto out = static_cast<unsigned char *>(destination);
  auto in = static_cast<const unsigned char *>(source);
  for (size_t i = 0; i < size; ++i) out[i] = in[i];
  return destination;
}

extern "C" void *memset(void *destination, int value, size_t size)
{
  auto out = static_cast<unsigned char *>(destination);
  for (size_t i = 0; i < size; ++i) out[i] = (unsigned char)value;
  return destination;
}

struct MonoDomain;
struct MonoAssembly;
struct MonoImage;
struct MonoClass;
struct MonoMethod;
struct MonoObject;
struct MonoThread;
struct MonoClassField;
struct MonoType;

static MonoDomain *g_root_domain;
static const syslang_hook_args *g_hook_args;

#ifndef LANGUAGE_ID
#define LANGUAGE_ID 11
#endif
#ifndef SYSLANG_DIAGNOSTIC
#define SYSLANG_DIAGNOSTIC 0
#endif

#if LANGUAGE_ID < 0 || LANGUAGE_ID > 30
#error "LANGUAGE_ID must be in the 0-30 range"
#endif

static MonoDomain *(*mono_get_root_domain)(void);
static MonoDomain *(*mono_domain_get)(void);
static MonoThread *(*mono_thread_attach)(MonoDomain *);
static void (*mono_thread_detach)(MonoThread *);
static MonoAssembly *(*mono_domain_assembly_open)(MonoDomain *, const char *);
static MonoImage *(*mono_assembly_get_image)(MonoAssembly *);
static MonoClass *(*mono_class_from_name)(MonoImage *, const char *, const char *);
static MonoObject *(*mono_object_new)(MonoDomain *, MonoClass *);
static MonoMethod *(*mono_class_get_method_from_name)(MonoClass *, const char *, int);
static MonoObject *(*mono_runtime_invoke)(MonoMethod *, void *, void **, MonoObject **);
static uint32_t (*mono_gchandle_new)(MonoObject *, int);
static void (*mono_gchandle_free)(uint32_t);
static MonoClass *(*mono_object_get_class)(MonoObject *);
static const char *(*mono_class_get_name)(MonoClass *);
static MonoClassField *(*mono_class_get_field_from_name)(MonoClass *, const char *);
static void (*mono_field_get_value)(MonoObject *, MonoClassField *, void *);
static MonoType *(*mono_class_get_type)(MonoClass *);
static MonoObject *(*mono_type_get_object)(MonoDomain *, MonoType *);
static void *(*mono_object_unbox)(MonoObject *);

#define LOG_PREFIX "[ps5-syslang]"

#if SYSLANG_LOGGING
static void log_line(const char *fmt, ...)
{
  char output[512] = LOG_PREFIX " ";
  const size_t prefix = sizeof(LOG_PREFIX " ") - 1;
  va_list ap;
  auto format = reinterpret_cast<int (*)(char *, size_t, const char *, va_list)>(g_hook_args->format);
  auto debug_out = reinterpret_cast<int (*)(int, const char *)>(g_hook_args->debug_out);

  va_start(ap, fmt);
  int length = format(output + prefix, sizeof(output) - prefix - 1, fmt, ap);
  va_end(ap);
  size_t end = length < 0 ? prefix : prefix + (size_t)length;
  if (end > sizeof(output) - 2) end = sizeof(output) - 2;
  output[end++] = '\n';
  output[end] = 0;
  debug_out(0, output);
}
#else
#define log_line(...) ((void)0)
#endif

static bool resolve_mono(void)
{
#define RESOLVE_MONO(name) name = reinterpret_cast<decltype(name)>(g_hook_args->name);
  SYSLANG_MONO_EXPORTS(RESOLVE_MONO)
#undef RESOLVE_MONO

  return mono_get_root_domain && mono_domain_get && mono_thread_attach && mono_domain_assembly_open &&
         mono_assembly_get_image && mono_class_from_name && mono_object_new &&
         mono_class_get_method_from_name && mono_runtime_invoke && mono_gchandle_new &&
         mono_gchandle_free && mono_thread_detach &&
         mono_object_get_class && mono_class_get_name &&
         mono_class_get_field_from_name && mono_field_get_value &&
         mono_class_get_type && mono_type_get_object && mono_object_unbox;
}

static bool invoke_method(MonoMethod *method, void *instance, void **args,
                          const char *label)
{
  MonoObject *exception = nullptr;
  mono_runtime_invoke(method, instance, args, &exception);
  if (exception) {
    log_line("%s exception: %s", label,
             mono_class_get_name(mono_object_get_class(exception)));
    return false;
  }
  // The language methods return void, so a null result is not an error.
  return true;
}

static int configured_language_id(void)
{
  return LANGUAGE_ID;
}

#if SYSLANG_DIAGNOSTIC == 3
static MonoObject *read_reference(MonoObject *object, const char *name)
{
  if (!object) return nullptr;
  MonoClassField *field = mono_class_get_field_from_name(mono_object_get_class(object), name);
  MonoObject *value = nullptr;
  if (field) mono_field_get_value(object, field, &value);
  return value;
}

static MonoObject *call_object(MonoClass *klass, MonoObject *object,
                               const char *name, int argc, void **args = nullptr)
{
  MonoMethod *method = mono_class_get_method_from_name(klass, name, argc);
  if (!method) {
    log_line("method missing: %s::%s", mono_class_get_name(klass), name);
    return nullptr;
  }
  MonoObject *exception = nullptr;
  MonoObject *result = mono_runtime_invoke(method, object, args, &exception);
  if (exception) {
    log_line("%s exception: %s", name, mono_class_get_name(mono_object_get_class(exception)));
    return nullptr;
  }
  return result;
}

static MonoObject *find_live_language(MonoImage *shellapp_image)
{
  MonoAssembly *assembly = mono_domain_assembly_open(
      g_root_domain, "/system_ex/common_ex/lib/ReactNative.PUI.dll");
  MonoImage *image = assembly ? mono_assembly_get_image(assembly) : nullptr;
  MonoClass *app_class = image ? mono_class_from_name(image, "ReactNative.PUI", "PUIReactApp") : nullptr;
  MonoClass *language_class = mono_class_from_name(
      shellapp_image, "ReactNative.Modules.ShellUI.Settings", "LanguageModule");
  if (!app_class || !language_class) return nullptr;
  MonoObject *apps = call_object(app_class, nullptr, "GetAllRunningApps", 0);
  if (!apps) return nullptr;
  uint32_t apps_handle = mono_gchandle_new(apps, 1);
  MonoClass *list_class = mono_object_get_class(apps);
  MonoObject *count_box = call_object(list_class, apps, "get_Count", 0);
  int count = count_box ? *(int *)mono_object_unbox(count_box) : 0;
  log_line("running React apps=%d", count);
  MonoObject *key = mono_type_get_object(g_root_domain, mono_class_get_type(language_class));
  uint32_t key_handle = key ? mono_gchandle_new(key, 1) : 0;
  MonoObject *found = nullptr;
  for (int index = 0; key && index < count && index < 64; ++index) {
    void *item_args[] = {&index};
    MonoObject *app = call_object(list_class, apps, "get_Item", 1, item_args);
    MonoObject *context = read_reference(app, "_reactContext");
    MonoObject *registry = context ? call_object(mono_object_get_class(context), context,
                                                "get_NMRegistry", 0) : nullptr;
    MonoObject *modules = read_reference(registry, "_moduleInstances");
    if (!modules) continue;
    MonoObject *module = nullptr;
    void *lookup_args[] = {key, &module};
    MonoObject *present = call_object(mono_object_get_class(modules), modules,
                                      "TryGetValue", 2, lookup_args);
    log_line("React app[%d]: context=%p registry=%p language=%p", index, context, registry, module);
    if (present && *(uint8_t *)mono_object_unbox(present) && module &&
        mono_object_get_class(module) == language_class) {
      found = module;
      break;
    }
  }
  if (key_handle) mono_gchandle_free(key_handle);
  mono_gchandle_free(apps_handle);
  return found;
}
#endif

static MonoObject *create_language_promise(uint32_t *handle)
{
  *handle = 0;
  MonoAssembly *assembly = mono_domain_assembly_open(
      g_root_domain, "/system_ex/common_ex/lib/ReactNative.PUI.dll");
  MonoImage *image = assembly ? mono_assembly_get_image(assembly) : nullptr;
  MonoClass *klass = image ? mono_class_from_name(image, "ReactNative.Bridge", "Promise") : nullptr;
  MonoMethod *ctor = klass ? mono_class_get_method_from_name(klass, ".ctor", 2) : nullptr;
  if (!ctor) {
    log_line("Promise constructor not found");
    return nullptr;
  }
  MonoObject *promise = mono_object_new(g_root_domain, klass);
  if (!promise) {
    log_line("Promise allocation failed");
    return nullptr;
  }
  *handle = mono_gchandle_new(promise, 1);
  // The audited Promise accepts absent JS callbacks and checks them in Resolve/Reject.
  void *args[] = {nullptr, nullptr};
  if (!invoke_method(ctor, promise, args, "Promise::.ctor()")) {
    mono_gchandle_free(*handle);
    *handle = 0;
    return nullptr;
  }
  return promise;
}

static int change_system_language(MonoImage *shellapp_image)
{
  MonoClass *language_class = mono_class_from_name(
      shellapp_image, "ReactNative.Modules.ShellUI.Settings", "LanguageModule");
  if (!language_class) {
    log_line("LanguageModule not found");
    return 1;
  }

  MonoObject *language = mono_object_new(g_root_domain, language_class);
  if (!language) {
    log_line("LanguageModule allocation failed");
    return 1;
  }
  uint32_t handle = mono_gchandle_new(language, 1);

  MonoMethod *ctor = mono_class_get_method_from_name(language_class, ".ctor", 0);
  if (ctor && !invoke_method(ctor, language, nullptr, "LanguageModule::.ctor()")) {
    mono_gchandle_free(handle);
    return 1;
  }

  int language_id = configured_language_id();
  // log_line("configured language_id=%d", language_id);
  MonoMethod *change = mono_class_get_method_from_name(
      language_class, "ChangeSystemLanguage", 2);
  if (!change) {
    log_line("ChangeSystemLanguage not found");
    mono_gchandle_free(handle);
    return 1;
  }

  uint32_t promise_handle = 0;
  MonoObject *promise = create_language_promise(&promise_handle);
  if (!promise) {
    mono_gchandle_free(handle);
    return 1;
  }
  void *change_args[] = {&language_id, promise};
  // The audited ShellApp AOT implementation already calls the private reload
  // method from ChangeSystemLanguage. Calling it again starts a second reload
  // while the first one's frame tasks/dialog completion are still pending.
  int result = invoke_method(change, language, change_args, "ChangeSystemLanguage") ? 0 : 1;
  mono_gchandle_free(promise_handle);
  // Queued managed closures retain their own reference to the module.
  mono_gchandle_free(handle);
  return result;
}

#ifndef SYSLANG_HOOK_HOME
#define SYSLANG_HOOK_HOME 0
#endif

/* Status codes reach the loader's debug notification. */
enum {
  HOME_EXITED_SHELL_APP = 0,
  HOME_EXITED_LAYER = 10,
  HOME_NO_APPSYSTEM = 20,
  HOME_NO_METHODS = 21,
  HOME_GET_LAST_FAILED = 22,
  HOME_EXIT_APP_FAILED = 23,
  HOME_LAYER_EXIT_FAILED = 24,
};

static int go_home(void)
{
  MonoAssembly *assembly = mono_domain_assembly_open(
      g_root_domain, "/system_ex/common_ex/lib/Sce.Vsh.ShellUI.AppSystem.dll");
  MonoImage *image = assembly ? mono_assembly_get_image(assembly) : nullptr;
  if (!image) return HOME_NO_APPSYSTEM;

  const char *ns = "Sce.Vsh.ShellUI.AppSystem";
  MonoClass *manager = mono_class_from_name(image, ns, "ShellAppManager");
  MonoClass *shell_app = mono_class_from_name(image, ns, "ShellApp");
  MonoClass *mediator = mono_class_from_name(image, ns, "LayerMediator");
  MonoMethod *get_last = manager ? mono_class_get_method_from_name(manager, "GetLastShellApp", 0) : nullptr;
  MonoMethod *exit_app = shell_app ? mono_class_get_method_from_name(shell_app, "ExitApp", 0) : nullptr;
  MonoMethod *layer_exit = mediator ? mono_class_get_method_from_name(mediator, "Exit", 2) : nullptr;
  if (!get_last || !exit_app || !layer_exit) return HOME_NO_METHODS;

  MonoObject *exception = nullptr;
  MonoObject *app = mono_runtime_invoke(get_last, nullptr, nullptr, &exception);
  if (exception) return HOME_GET_LAST_FAILED;
  if (app) {
    uint32_t handle = mono_gchandle_new(app, 1);
    bool ok = invoke_method(exit_app, app, nullptr, "ShellApp::ExitApp");
    mono_gchandle_free(handle);
    return ok ? HOME_EXITED_SHELL_APP : HOME_EXIT_APP_FAILED;
  }

  int layer = 4;  // MediateLayer.ShellApp
  uint8_t send_cronos_event = 0;
  void *args[] = {&layer, &send_cronos_event};
  return invoke_method(layer_exit, nullptr, args, "LayerMediator::Exit")
             ? HOME_EXITED_LAYER : HOME_LAYER_EXIT_FAILED;
}

static int run_hook(void)
{
  log_line("hook starting: language=%d", LANGUAGE_ID);
  if (SYSLANG_DIAGNOSTIC == 1) {
    log_line("diagnostic native complete");
    return 0;
  }

  if (!resolve_mono()) {
    log_line("not running in SceShellUI");
    return 1;
  }

  MonoDomain *current_domain = mono_domain_get();
  MonoDomain *root_domain = mono_get_root_domain();
  log_line("Mono domains: current=%p root=%p", current_domain, root_domain);
  g_root_domain = current_domain ? current_domain : root_domain;
  if (!g_root_domain) {
    log_line("Mono domain not found");
    return 1;
  }
  // The interrupted ShellUI thread belongs to ShellUI. Attach is idempotent;
  // do not detach a borrowed thread or change its pthread lifetime.
  if (!current_domain && !mono_thread_attach(g_root_domain)) {
    log_line("Mono attach failed");
    return 1;
  }

  if (SYSLANG_HOOK_HOME) return go_home();

  MonoAssembly *shellapp = mono_domain_assembly_open(
      g_root_domain,
      "/system_ex/common_ex/lib/Sce.Vsh.ShellUI.ReactNativeShellApp.dll");
  MonoImage *shellapp_image = shellapp ? mono_assembly_get_image(shellapp) : nullptr;
  if (!shellapp_image) {
    log_line("ReactNativeShellApp not found");
    return 1;
  }

  int result = 0;
  if (SYSLANG_DIAGNOSTIC == 2) {
    log_line("diagnostic Mono complete");
#if SYSLANG_DIAGNOSTIC == 3
  } else if (SYSLANG_DIAGNOSTIC == 3) {
    MonoObject *live = find_live_language(shellapp_image);
    log_line("diagnostic live module complete: language=%p", live);
    (void)live;
#endif
  } else {
    result = change_system_language(shellapp_image);
    log_line("ChangeSystemLanguage invocation result=%d", result);
  }
  return result;
}

/* Ordinary C ABI: no SDK CRT, import loader, heap, or kernel descriptors. */
extern "C" int syslang_hook_entry(const syslang_hook_args *args)
{
  if (!args) return 1;
#if SYSLANG_LOGGING
  if (!args->format || !args->debug_out) return 1;
#endif
  g_hook_args = args;
  return run_hook();
}
