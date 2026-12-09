// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ps5/kernel.h>

#include "elfldr.h"
#include "pt.h"
#include "hook_args.h"
#include "syslang_log.h"

extern unsigned char shellui_hook_elf[];
extern unsigned int shellui_hook_elf_len;
extern int sceSystemServiceParamGetInt(int param_id, int *value);
extern int sceKernelSendNotificationRequest(int device, void *request, size_t size, int blocking);
extern int sceKernelDebugOutText(int channel, const char *text);
extern unsigned char shellui_home_elf[];
extern unsigned int shellui_home_elf_len;

#ifndef SYSLANG_GO_HOME
#define SYSLANG_GO_HOME 1
#endif
#ifndef SYSLANG_GO_HOME_DEBUG
#define SYSLANG_GO_HOME_DEBUG 0
#endif
/* The language change reloads ShellUI asynchronously and reopens Settings. */
#ifndef SYSLANG_GO_HOME_DELAY_MS
#define SYSLANG_GO_HOME_DELAY_MS 1000
#endif

#ifndef LANGUAGE_ID
#define LANGUAGE_ID 11
#endif

#if LANGUAGE_ID < 0 || LANGUAGE_ID > 30
#error "LANGUAGE_ID must be in the 0-30 range"
#endif

#define SCE_SYSTEM_SERVICE_PARAM_ID_LANG 1
// #define LOG_PREFIX "[ps5-syslang-loader]"
#define NOTIFY_PREFIX "PS5 SysLang:"

typedef struct NotifyRequest {
  char reserved[45];
  char message[3075];
} NotifyRequest;

typedef struct LanguageText {
  const char *name;
  const char *already_fmt;
} LanguageText;

#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

static const LanguageText kLanguageTexts[] = {
    {"日本語", "すでに%sです"},
    {"English (United States)", "Already %s"},
    {"Français", "Déjà en %s"},
    {"Español", "Ya está en %s"},
    {"Deutsch", "Bereits %s"},
    {"Italiano", "Già %s"},
    {"Nederlands", "Al %s"},
    {"Português (Portugal)", "Já está em %s"},
    {"Русский", "Уже %s"},
    {"한국어", "이미 %s입니다"},
    {"繁體中文", "已經是%s"},
    {"简体中文", "已经是%s"},
    {"Suomi", "Jo %s"},
    {"Svenska", "Redan %s"},
    {"Dansk", "Allerede %s"},
    {"Norsk", "Allerede %s"},
    {"Polski", "Już %s"},
    {"Português (Brasil)", "Já está em %s"},
    {"English (United Kingdom)", "Already %s"},
    {"Türkçe", "Zaten %s"},
    {"Español (Latinoamérica)", "Ya está en %s"},
    {"العربية", "بالفعل %s"},
    {"Français (Canada)", "Déjà en %s"},
    {"Čeština", "Již %s"},
    {"Magyar", "Már %s"},
    {"Ελληνικά", "Ήδη %s"},
    {"Română", "Deja %s"},
    {"ไทย", "เป็น%sอยู่แล้ว"},
    {"Tiếng Việt", "Đã là %s"},
    {"Bahasa Indonesia", "Sudah %s"},
    {"Українська", "Вже %s"},
};

static int is_valid_language_id(int language_id);
/*
static void log_line(const char *fmt, ...)
{
  (void)fmt;
  char line[512];
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);

  char output[sizeof(line) + sizeof(LOG_PREFIX) + 4];
  snprintf(output, sizeof(output), LOG_PREFIX " %s\n", line);
  sceKernelDebugOutText(0, output);
}
*/
static void notify(const char *fmt, ...)
{
  NotifyRequest request;
  char message[sizeof(request.message)];
  va_list ap;

  memset(&request, 0, sizeof(request));
  va_start(ap, fmt);
  vsnprintf(message, sizeof(message), fmt, ap);
  va_end(ap);

  snprintf(request.message, sizeof(request.message), NOTIFY_PREFIX " %s", message);
  sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
}

static const char *language_name_from_id(int language_id)
{
  if (!is_valid_language_id(language_id)) {
    return "Unknown";
  }

  return kLanguageTexts[language_id].name;
}

static const char *already_format_from_id(int language_id)
{
  if (!is_valid_language_id(language_id)) {
    return NULL;
  }

  return kLanguageTexts[language_id].already_fmt;
}

static void notify_already_language(int language_id)
{
  const char *fmt = already_format_from_id(language_id);
  if (!fmt) {
    notify("invalid language_id");
    return;
  }

  notify(fmt, language_name_from_id(language_id));
}

static int is_valid_language_id(int language_id)
{
  return language_id >= 0 && language_id < (int)ARRAY_SIZE(kLanguageTexts);
}

/* Attach, inject and wait for the hook's status word (-1 on timeout).
 * Returns nonzero, after notifying, when the injection itself failed. */
static int run_hook_elf(pid_t pid, uint8_t *elf, const struct syslang_hook_args *args,
                        const char *what, int *status)
{
  *status = -1;
  if (pt_attach_event_wait(pid, 5000)) {
    notify("could not acquire a verified ShellUI wait site");
    return 1;
  }
  SYSLANG_LOG("[ps5-syslang-loader] attached pid=%d for %s hook\n", pid, what);

  struct elfldr_injection injection = {0};
  if (elfldr_exec_preserved(pid, elf, args, &injection)) {
    notify("preserved injection failed");
    return 1;
  }

  for (int i = 0; i < 100 && *status == -1; ++i) {
    if (kernel_proc_copyout(pid, injection.status_addr, status, sizeof(*status))) {
      notify("failed to read hook completion status");
      return 1;
    }
    if (*status == -1) {
      usleep(50000);
    }
  }
  SYSLANG_LOG("[ps5-syslang-loader] pid=%d %s hook_result=%#x\n", pid, what, *status);
  /* Managed exceptions also return normally and must release their mappings.
   * A timeout leaves memory intact because the hook may still be using it. */
  if (*status != -1 && elfldr_cleanup_preserved(pid, &injection)) {
    notify("%s hook returned, but resource cleanup failed", what);
    return 1;
  }
  return 0;
}

static void navigate_to_home(pid_t pid, const struct syslang_hook_args *args)
{
  int status;
  usleep(SYSLANG_GO_HOME_DELAY_MS * 1000);
  if (run_hook_elf(pid, shellui_home_elf, args, "home", &status)) return;
#if SYSLANG_GO_HOME_DEBUG
  notify("home hook status=%d", status);
#else
  if (status != 0 && status != 10) notify("could not return home (%d)", status);
#endif
}

int main(void)
{
  setvbuf(stdout, NULL, _IONBF, 0);
  int language_id = LANGUAGE_ID;
  int current_language_id = -1;

  if (sceSystemServiceParamGetInt(SCE_SYSTEM_SERVICE_PARAM_ID_LANG,
                                  &current_language_id) == 0) {
    if (current_language_id == language_id) {
      notify_already_language(language_id);
      return 0;
    }

    // log_line("current language=%d target=%d", current_language_id, language_id);
  }// else {
    // log_line("failed to query current language via sceSystemServiceParamGetInt(%d); continuing", SCE_SYSTEM_SERVICE_PARAM_ID_LANG);
  //}

  if (elfldr_sanity_check(shellui_hook_elf, shellui_hook_elf_len) ||
      (SYSLANG_GO_HOME && elfldr_sanity_check(shellui_home_elf, shellui_home_elf_len))) {
    notify("embedded hook ELF is invalid");
    return 1;
  }

  // log_line("finding SceShellUI");

  pid_t pid = elfldr_find_pid("SceShellUI");
  if (pid < 0) {
    notify("SceShellUI not found");
    return 1;
  }

  struct syslang_hook_args hook_args = {0};
  if (elfldr_resolve_language_args(pid, &hook_args)) {
    notify("could not resolve ShellUI language hook exports");
    return 1;
  }
  SYSLANG_LOG("[ps5-syslang-loader] attaching pid=%d target=%d\n", pid, language_id);

  // log_line("injecting hook ELF into pid=%d", pid);

  int status;
  if (run_hook_elf(pid, shellui_hook_elf, &hook_args, "language", &status)) return 1;
  if (status != 0) {
    notify("hook failed or timed out (%#x)", status);
    return 1;
  }

  // log_line("injected; language switch hook is active");
  if (SYSLANG_GO_HOME) navigate_to_home(pid, &hook_args);
  return 0;
}
