/*
 * Linux rootkit monitoring – public interface.
 *
 * This header exposes a minimal API used by other introcore Linux
 * components (detours, hooks, guest init) to notify the rootkit
 * monitor about interesting events. Detection logic lives in the
 * corresponding implementation file(s).
 */

#ifndef _LIXROOTKIT_H_
#define _LIXROOTKIT_H_

#include "introcore.h"

//
// Lifecycle.
//

// Initialize the Linux rootkit monitoring subsystem.
// Must be called after the Linux guest has been identified and the
// CAMI profile has been loaded.
INTSTATUS
IntLixRootkitInit(
    void
    );

// Tear down any state allocated by IntLixRootkitInit.
void
IntLixRootkitUninit(
    void
    );

// Periodic work entry point, intended to be called from an existing
// timer/heartbeat (for example the integrity timer) in order to run
// cross‑view checks and lightweight analysis without impacting hot
// hook paths.
void
IntLixRootkitPeriodicCheck(
    void
    );

// Query whether the Linux rootkit subsystem has finished initialization.
BOOLEAN
IntLixRootkitIsInitialized(
    void
    );

//
// Event notification entry points.
// These are called from detour / hook callbacks and should keep the
// work done on the hot path minimal (typically just buffering state
// for later analysis).
//

// Notified when the Linux kernel commit_creds() function is executed.
// Parameters are guest virtual addresses; they are intentionally kept
// generic so that the implementation can decide how much semantic
// decoding it wants to perform.
void
IntLixRootkitOnCommitCreds(
    _In_ QWORD TaskGva,
    _In_ QWORD OldCredGva,
    _In_ QWORD NewCredGva,
    _In_ QWORD CallerRip
    );

#endif // _LIXROOTKIT_H_
