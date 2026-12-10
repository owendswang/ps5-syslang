// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <stdint.h>

/* Resolve ShellUI's existing exports in the loader, without starting a second
 * SDK runtime or installing kernel-access descriptors in ShellUI. */
#define SYSLANG_MONO_EXPORTS(X) \
  X(mono_get_root_domain) \
  X(mono_domain_get) \
  X(mono_thread_attach) \
  X(mono_domain_assembly_open) \
  X(mono_assembly_get_image) \
  X(mono_class_from_name) \
  X(mono_object_new) \
  X(mono_class_get_method_from_name) \
  X(mono_runtime_invoke) \
  X(mono_object_get_virtual_method) \
  X(mono_gchandle_new) \
  X(mono_gchandle_get_target) \
  X(mono_gchandle_free) \
  X(mono_object_get_class) \
  X(mono_class_get_name) \
  X(mono_class_get_parent) \
  X(mono_object_unbox)

enum syslang_operation {
  SYSLANG_CHANGE,
  SYSLANG_POLL,
  SYSLANG_RELEASE_WATCH
};

struct syslang_hook_args {
  uintptr_t format;
  uintptr_t debug_out;
#define SYSLANG_EXPORT_FIELD(name) uintptr_t name;
  SYSLANG_MONO_EXPORTS(SYSLANG_EXPORT_FIELD)
#undef SYSLANG_EXPORT_FIELD
  uint32_t operation;
  uint32_t waiting_scene_handle;
  uint32_t waiting_scene_started;
  uint32_t scene_ready;
};
