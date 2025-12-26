/*
 * Copyright (c) 2020 Bitdefender
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef _LIX_NET_H_
#define _LIX_NET_H_

#include "intronet.h"
#include "lixprocess.h"

//
// 限制单次 FD 枚举的最大文件描述符数量, 以避免异常大的 fdtable 带来过高开销。
// 该上限同时被 lixnet.c 和 CV‑7 (lixrk_views.c) 复用。
//
#define LIX_FDTABLE_MAX_FDS_CAP     2048u


typedef void
(*PFUNC_IterateConnectionsCallback)(
    _In_ INTRONET_ENDPOINT *Endpoint
    );

INTSTATUS
IntLixNetIterateTaskConnections(
    _In_ LIX_TASK_OBJECT *Task,
    _In_ PFUNC_IterateConnectionsCallback Callback
    );

INTSTATUS
IntLixNetSendTaskConnections(
    _In_ LIX_TASK_OBJECT *Task
    );

INTSTATUS
IntLixNetSendGuestConnections(
    void
    );

#endif // _LIX_NET_H_
