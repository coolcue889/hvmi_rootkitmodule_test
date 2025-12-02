/*
 * Linux rootkit detector – cross‑view diff rules (skeleton).
 *
 * This header declares simple cross‑view diff detectors for processes and
 * modules. The initial implementation only performs a naive set difference
 * between logical and physical views and emits Rootkit events for any
 * entries present in the physical view but missing from the logical one.
 */

#ifndef _LIXRK_DETECTOR_H_
#define _LIXRK_DETECTOR_H_

#include "introcore.h"
#include "lixrk_views.h"

// Run cross‑view checks for processes; emits rkEventHiddenProcess alerts
// when entries are present in the physical view but missing from the
// logical view.
INTSTATUS
IntLixRkDetectProcessCrossView(
    _In_ const LIX_RK_PROCESS_VIEWS *Views
    );

// Run cross‑view checks for modules; emits rkEventHiddenModule alerts
// when entries are present in the physical view but missing from the
// logical view.
INTSTATUS
IntLixRkDetectModuleCrossView(
    _In_ const LIX_RK_MODULE_VIEWS *Views
    );

#endif // _LIXRK_DETECTOR_H_

