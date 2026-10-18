// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#ifndef SYSLANG_LOGGING
#define SYSLANG_LOGGING 0
#endif

#if SYSLANG_LOGGING
#define SYSLANG_LOG(...) printf(__VA_ARGS__)
#define SYSLANG_KLOG(...) klog_printf(__VA_ARGS__)
#else
#define SYSLANG_LOG(...) ((void)0)
#define SYSLANG_KLOG(...) ((void)0)
#endif
