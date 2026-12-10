// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <ps5/kernel.h>

#include "elfldr.h"
#include "pt.h"
#include "hook_args.h"
#include "syslang_log.h"
#include SYSLANG_MESSAGES

extern unsigned char shellui_hook_elf[];
extern unsigned int shellui_hook_elf_len;
extern int sceSystemServiceParamGetInt(int param_id, int *value);
extern int sceKernelSendNotificationRequest(int device, void *request, size_t size, int blocking);

#ifndef LANGUAGE_ID
#define LANGUAGE_ID 11
#endif

#if LANGUAGE_ID < 0 || LANGUAGE_ID > 30
#error "LANGUAGE_ID must be in the 0-30 range"
#endif

#define SCE_SYSTEM_SERVICE_PARAM_ID_LANG 1
#define NOTIFY_PREFIX "PS5 SysLang:"

typedef struct NotifyRequest {
  char reserved[45];
  char message[3075];
} NotifyRequest;


static void __attribute__((format(printf, 1, 2))) notify(const char *fmt, ...)
{
  NotifyRequest request;
  char message[sizeof(request.message)];
  va_list ap;

  memset(&request, 0, sizeof(request));
  va_start(ap, fmt);
  vsnprintf(message, sizeof(message), fmt, ap);
  va_end(ap);

  snprintf(request.message, sizeof(request.message), NOTIFY_PREFIX " %s", message);
  // Keep failure notifications available to the payload sender in release builds.
  printf("%s\n", request.message);
  sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
}

static int run_language_hook(pid_t pid, struct syslang_hook_args *args)
{
  struct elfldr_injection injection = {0};
  int exec_error = -1;
  for (int attempt = 0; attempt < 5; ++attempt) {
    if (pt_attach_event_wait(pid, 5000)) {
      if (attempt + 1 < 5) {
        usleep(20000);
        continue;
      }
      notify(MSG_WAIT_SITE);
      return -1;
    }
    memset(&injection, 0, sizeof(injection));
    exec_error = elfldr_exec_preserved(pid, shellui_hook_elf, args, &injection);
    if (!exec_error) break;
    if (attempt + 1 < 5) usleep(20000);
  }
  if (exec_error) {
    notify(MSG_INJECTION);
    return -1;
  }
  int status = -1;
  for (int i = 0; i < 100 && status == -1; ++i) {
    if (kernel_proc_copyout(pid, injection.status_addr, &status, sizeof(status))) break;
    if (status == -1) usleep(50000);
  }
  if (status == -1) {
    notify(MSG_HOOK_STATUS);
    return -1;
  }
  struct syslang_hook_args result;
  int read_error = kernel_proc_copyout(pid, injection.args, &result, sizeof(result));
  usleep(10000);
  int cleanup_error = -1;
  for (int i = 0; i < 250 && cleanup_error != 0; ++i) {
    cleanup_error = elfldr_cleanup_preserved(pid, &injection);
    if (cleanup_error && i + 1 < 250) usleep(20000);
  }
  if (cleanup_error) {
    notify(MSG_CLEANUP);
    return -1;
  }
  if (read_error) {
    notify(MSG_SCENE_STATUS);
    return -1;
  }
  args->waiting_scene_handle = result.waiting_scene_handle;
  args->waiting_scene_started = result.waiting_scene_started;
  args->scene_ready = result.scene_ready;
  SYSLANG_LOG("[ps5-syslang-loader] operation=%u hook_result=%#x waiting=%u ready=%u\n",
              args->operation, status, args->waiting_scene_handle, args->scene_ready);
  return status;
}

extern int sceUserServiceInitialize(const int *);
extern int sceUserServiceGetForegroundUser(int *);
extern int sceShellUIUtilInitialize(void);
extern int sceShellUIUtilLaunchByUri(const char *, void *);

static int navigate_home(void)
{
  struct { uint32_t size; int user_id; } param = {sizeof(param), 0};
  if (sceUserServiceGetForegroundUser(&param.user_id) < 0) return -1;
  int result = sceShellUIUtilLaunchByUri("pshomeui:navigateToHome?bootCondition=psButton", &param);
  SYSLANG_LOG("[ps5-syslang-loader] Home URI result=%#x\n", result);
  return result < 0 ? -1 : 0;
}

static double monotonic_seconds(void)
{
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
  return now.tv_sec + now.tv_nsec / 1000000000.0;
}

static int wait_for_language_scene(pid_t pid, struct syslang_hook_args *args)
{
  double now = monotonic_seconds();
  if (now < 0) return 1;
  double deadline = now + 10;
  args->operation = SYSLANG_POLL;
  while ((now = monotonic_seconds()) >= 0 && now < deadline) {
    if (elfldr_find_pid("SceShellUI") != pid) return -1;
    int status = run_language_hook(pid, args);
    if (status) return status;
    int language = -1;
    if (args->scene_ready &&
        (sceSystemServiceParamGetInt(SCE_SYSTEM_SERVICE_PARAM_ID_LANG, &language) != 0 ||
         language != LANGUAGE_ID)) {
      notify(MSG_LOCALE_CHECK);
      return 1;
    }
    now = monotonic_seconds();
    if (now < 0 || now >= deadline) break;
    if (args->scene_ready) return 0;
    usleep(100000);
  }
  notify(MSG_SCENE_TIMEOUT);
  return 1;
}

int main(void)
{
  setvbuf(stdout, NULL, _IONBF, 0);
  int language_id = LANGUAGE_ID;
  int current_language_id = -1;

  if (sceSystemServiceParamGetInt(SCE_SYSTEM_SERVICE_PARAM_ID_LANG,
                                  &current_language_id) == 0) {
    if (current_language_id == language_id) {
      notify(MSG_ALREADY);
      return 0;
    }
  }

  if (elfldr_sanity_check(shellui_hook_elf, shellui_hook_elf_len)) {
    notify(MSG_BAD_ELF);
    return 1;
  }

  pid_t pid = elfldr_find_pid("SceShellUI");
  if (pid < 0) {
    notify(MSG_NO_SHELLUI);
    return 1;
  }

  struct syslang_hook_args hook_args = {0};
  if (elfldr_resolve_language_args(pid, &hook_args)) {
    notify(MSG_EXPORTS);
    return 1;
  }
  int priority = 256;
  (void)sceUserServiceInitialize(&priority);
  if (sceShellUIUtilInitialize() < 0) {
    notify(MSG_HOME_INIT);
    return 1;
  }
  int status = run_language_hook(pid, &hook_args);
  SYSLANG_LOG("[ps5-syslang-loader] pid=%d target=%d hook_result=%#x\n",
         pid, language_id, status);
  if (status < 0) return 1;
  if (!status) status = wait_for_language_scene(pid, &hook_args);
  // A failed/unknown injection cannot safely be followed by another hook.
  if (status < 0) return 1;
  if (hook_args.waiting_scene_handle) {
    hook_args.operation = SYSLANG_RELEASE_WATCH;
    if (run_language_hook(pid, &hook_args)) {
      notify(MSG_WATCH_RELEASE);
      return 1;
    }
  }
  if (status != 0) {
    notify(MSG_SWITCH_FAILURE, (unsigned int)status);
    return 1;
  }
  current_language_id = -1;
  if (elfldr_find_pid("SceShellUI") != pid ||
      sceSystemServiceParamGetInt(SCE_SYSTEM_SERVICE_PARAM_ID_LANG, &current_language_id) ||
      current_language_id != language_id || navigate_home()) {
    notify(MSG_HOME_FAILURE);
    return 1;
  }
  return 0;
}
