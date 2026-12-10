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

static MonoDomain *g_root_domain;
static syslang_hook_args *g_hook_args;

#ifndef LANGUAGE_ID
#define LANGUAGE_ID 11
#endif

#if LANGUAGE_ID < 0 || LANGUAGE_ID > 30
#error "LANGUAGE_ID must be in the 0-30 range"
#endif

static MonoDomain *(*mono_get_root_domain)(void);
static MonoDomain *(*mono_domain_get)(void);
static MonoThread *(*mono_thread_attach)(MonoDomain *);
static MonoAssembly *(*mono_domain_assembly_open)(MonoDomain *, const char *);
static MonoImage *(*mono_assembly_get_image)(MonoAssembly *);
static MonoClass *(*mono_class_from_name)(MonoImage *, const char *, const char *);
static MonoObject *(*mono_object_new)(MonoDomain *, MonoClass *);
static MonoMethod *(*mono_class_get_method_from_name)(MonoClass *, const char *, int);
static MonoObject *(*mono_runtime_invoke)(MonoMethod *, void *, void **, MonoObject **);
static MonoMethod *(*mono_object_get_virtual_method)(MonoObject *, MonoMethod *);
static uint32_t (*mono_gchandle_new)(MonoObject *, int);
static MonoObject *(*mono_gchandle_get_target)(uint32_t);
static void (*mono_gchandle_free)(uint32_t);
static MonoClass *(*mono_object_get_class)(MonoObject *);
static const char *(*mono_class_get_name)(MonoClass *);
static MonoClass *(*mono_class_get_parent)(MonoClass *);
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
         mono_class_get_method_from_name && mono_runtime_invoke && mono_object_get_virtual_method && mono_gchandle_new &&
         mono_gchandle_get_target && mono_gchandle_free &&
         mono_object_get_class && mono_class_get_name && mono_class_get_parent &&
         mono_object_unbox;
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

/* Each sample runs briefly at the verified wait site. The loader sleeps outside
 * ShellUI, allowing the frame thread and scene animations to keep progressing. */
struct SceneWatch {
  MonoMethod *app_instance, *active, *manager_instance, *idle;
  MonoMethod *alive, *parent, *running, *queued;
  bool valid;

  static bool name_is(const char *actual, const char *expected)
  {
    if (!actual) return false;
    while (*actual && *actual == *expected) { ++actual; ++expected; }
    return *actual == *expected;
  }

  static MonoMethod *find_method(MonoClass *klass, const char *name)
  {
    for (; klass; klass = mono_class_get_parent(klass)) {
      MonoMethod *method = mono_class_get_method_from_name(klass, name, 0);
      if (method) return method;
    }
    return nullptr;
  }

  MonoObject *call(MonoMethod *method, MonoObject *object, void **args = nullptr)
  {
    if (!valid) return nullptr;
    if (object) method = mono_object_get_virtual_method(object, method);
    if (!method) { valid = false; return nullptr; }
    MonoObject *exception = nullptr;
    MonoObject *result = mono_runtime_invoke(method, object, args, &exception);
    if (exception) {
      log_line("scene query exception: %s", mono_class_get_name(mono_object_get_class(exception)));
      valid = false;
    }
    return result;
  }

  bool flag(MonoMethod *method, MonoObject *object)
  {
    MonoObject *value = call(method, object);
    if (!value) {
      log_line("scene boolean query returned null");
      valid = false;
      return false;
    }
    return *(uint8_t *)mono_object_unbox(value) != 0;
  }

  bool resolve()
  {
    MonoAssembly *assembly = mono_domain_assembly_open(
        g_root_domain, "/system_ex/common_ex/lib/Sce.PlayStation.PUI.dll");
    MonoImage *image = assembly ? mono_assembly_get_image(assembly) : nullptr;
    if (!image) return false;
    MonoClass *app = mono_class_from_name(image, "Sce.PlayStation.PUI", "Application");
    MonoClass *manager = mono_class_from_name(image, "Sce.PlayStation.PUI", "SceneManager");
    MonoClass *scene = mono_class_from_name(image, "Sce.PlayStation.PUI", "SceneBase");
    MonoClass *node = mono_class_from_name(image, "Sce.PlayStation.PUI", "UINode");
    if (!app || !manager || !scene || !node) return false;
    app_instance = mono_class_get_method_from_name(app, "get_Instance", 0);
    active = mono_class_get_method_from_name(app, "get_FocusActiveScene", 0);
    manager_instance = mono_class_get_method_from_name(manager, "get_Instance", 0);
    // The spelling is taken from the PUI metadata.
    idle = mono_class_get_method_from_name(manager, "IsSeneQueueIdle", 0);
    alive = mono_class_get_method_from_name(scene, "get_IsAlive", 0);
    parent = mono_class_get_method_from_name(scene, "get_SuperScene", 0);
    running = mono_class_get_method_from_name(node, "IsTransitionRunning", 0);
    queued = mono_class_get_method_from_name(node, "IsTransitionQueueing", 0);
    valid = app_instance && active && manager_instance && idle &&
            alive && parent && running && queued;
    return valid;
  }

  int sample(bool finalize = false)
  {
    g_hook_args->scene_ready = 0;
    MonoObject *app = call(app_instance, nullptr);
    uint32_t app_handle = app ? mono_gchandle_new(app, 1) : 0;
    MonoObject *manager = call(manager_instance, nullptr);
    uint32_t manager_handle = manager ? mono_gchandle_new(manager, 1) : 0;
    if (!app || !manager) valid = false;
    MonoObject *focus = valid ? call(active, app) : nullptr;
    uint32_t focus_handle = focus ? mono_gchandle_new(focus, 1) : 0;

    const char *focus_class = focus ? mono_class_get_name(mono_object_get_class(focus)) : "none";
    if (valid && focus && !g_hook_args->waiting_scene_handle &&
        (name_is(focus_class, "SystemLanguageChangingScene") || name_is(focus_class, "WaitingScene"))) {
      g_hook_args->waiting_scene_handle = mono_gchandle_new(focus, 1);
      g_hook_args->waiting_scene_started = 0;
    }

    bool finished = false;
    if (valid && g_hook_args->waiting_scene_handle) {
      MonoObject *waiting = mono_gchandle_get_target(g_hook_args->waiting_scene_handle);
      if (!waiting) valid = false;
      else {
        MonoMethod *unloaded = find_method(mono_object_get_class(waiting), "get_IsUnloaded");
        if (!unloaded) valid = false;
        else {
          finished = flag(unloaded, waiting);
          MonoMethod *killed = find_method(mono_object_get_class(waiting), "get_IsKilled");
          if (!finished && killed) finished = flag(killed, waiting);
          // A newly queued scene can initially report Unloaded. Require this
          // exact object to have reached Alive before accepting its teardown.
          if (!finished && flag(alive, waiting))
            g_hook_args->waiting_scene_started = 1;
        }
      }
    }
    bool quiet = valid && flag(idle, manager);
    log_line("scene queue idle=%d", quiet);
    if (!focus) quiet = false;
    // Include ancestor transitions, which can animate an otherwise idle child.
    int depth = 0;
    for (MonoObject *scene = focus; scene && quiet;) {
      uint32_t scene_handle = mono_gchandle_new(scene, 1);
      bool is_alive = flag(alive, scene);
      bool is_running = flag(running, scene);
      bool is_queued = flag(queued, scene);
      log_line("scene ancestor[%d]: %s alive=%d running=%d queued=%d", depth,
               mono_class_get_name(mono_object_get_class(scene)), is_alive, is_running, is_queued);
      if (++depth > 64 || !is_alive || is_running || is_queued)
        quiet = false;
      MonoObject *next = quiet ? call(parent, scene) : nullptr;
      mono_gchandle_free(scene_handle);
      scene = next;
    }
    bool started = g_hook_args->waiting_scene_started != 0;
    bool ready = valid && started && finished && quiet;
    if (ready && finalize) {
      // Check for a scene change during the ancestor queries before releasing
      // the observation root and returning readiness to the loader.
      ready = call(active, app) == focus && flag(idle, manager) &&
              flag(alive, focus) && !flag(running, focus) && !flag(queued, focus);
      if (valid && ready) {
        mono_gchandle_free(g_hook_args->waiting_scene_handle);
        g_hook_args->waiting_scene_handle = 0;
        g_hook_args->waiting_scene_started = 0;
      }
    }
    g_hook_args->scene_ready = valid && ready;
    log_line("scene sample: focus=%s waiting=%u started=%d unloaded=%d quiet=%d valid=%d ready=%u",
             focus_class, g_hook_args->waiting_scene_handle, started, finished, quiet, valid,
             g_hook_args->scene_ready);
    if (focus_handle) mono_gchandle_free(focus_handle);
    if (manager_handle) mono_gchandle_free(manager_handle);
    if (app_handle) mono_gchandle_free(app_handle);
    return valid ? 0 : 1;
  }
};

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

  int language_id = LANGUAGE_ID;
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

static int run_hook(void)
{
  log_line("hook starting: language=%d", LANGUAGE_ID);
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

  SceneWatch watch = {};
  if (g_hook_args->operation == SYSLANG_RELEASE_WATCH) {
    if (g_hook_args->waiting_scene_handle)
      mono_gchandle_free(g_hook_args->waiting_scene_handle);
    g_hook_args->waiting_scene_handle = 0;
    g_hook_args->waiting_scene_started = 0;
    g_hook_args->scene_ready = 0;
    return 0;
  }
  if (!watch.resolve()) {
    log_line("scene completion APIs unavailable");
    return 1;
  }
  if (g_hook_args->operation == SYSLANG_POLL) return watch.sample(true);
  if (g_hook_args->operation != SYSLANG_CHANGE) return 1;

  MonoAssembly *shellapp = mono_domain_assembly_open(
      g_root_domain,
      "/system_ex/common_ex/lib/Sce.Vsh.ShellUI.ReactNativeShellApp.dll");
  MonoImage *shellapp_image = shellapp ? mono_assembly_get_image(shellapp) : nullptr;
  if (!shellapp_image) {
    log_line("ReactNativeShellApp not found");
    return 1;
  }

  // Reject an existing language-changing scene before starting another change.
  if (watch.sample() || g_hook_args->waiting_scene_handle) return 1;
  int result = change_system_language(shellapp_image);
  log_line("ChangeSystemLanguage invocation result=%d", result);
  if (!result) result = watch.sample();
  return result;
}

/* Ordinary C ABI: no SDK CRT, import loader, heap, or kernel descriptors. */
extern "C" int syslang_hook_entry(syslang_hook_args *args)
{
  if (!args) return 1;
#if SYSLANG_LOGGING
  if (!args->format || !args->debug_out) return 1;
#endif
  g_hook_args = args;
  return run_hook();
}
