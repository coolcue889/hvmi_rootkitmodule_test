/*
 * Linux rootkit unified evidence helpers (P0-1).
 *
 * These helpers initialize the versioned ROOTKIT_EVIDENCE block inside
 * EVENT_ROOTKIT_VIOLATION in a consistent manner across cross-view,
 * anchor/integrity and behavior alerts.
 */

#ifndef _LIXRK_EVIDENCE_H_
#define _LIXRK_EVIDENCE_H_

#include "introcore.h"  // EVENT_ROOTKIT_VIOLATION / ROOTKIT_EVIDENCE
#include "guests.h"     // gGuest.TimerCalls

static __inline void
IntLixRkEvidenceInit(
    _Inout_ EVENT_ROOTKIT_VIOLATION *Event,
    _In_ ROOTKIT_EVIDENCE_CLASS Class,
    _In_ DWORD ValidFlags,
    _In_ DWORD TriggerFlags
    )
{
    if (NULL == Event)
    {
        return;
    }

    Event->Evidence.Version      = ROOTKIT_EVIDENCE_VERSION;
    Event->Evidence.Class        = (DWORD)Class;
    Event->Evidence.ValidFlags   = ValidFlags;
    Event->Evidence.TriggerFlags = TriggerFlags;

    Event->Evidence.GuestTick     = gGuest.TimerCalls;
    Event->Evidence.CorrelationId = Event->Evidence.GuestTick;
}

#endif // _LIXRK_EVIDENCE_H_

