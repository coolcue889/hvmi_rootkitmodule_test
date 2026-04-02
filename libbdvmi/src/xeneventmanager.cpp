// Copyright (c) 2015-2019 Bitdefender SRL, All rights reserved.
//
// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 3.0 of the License, or (at your option) any later version.
//
// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public
// License along with this library.

#define BDVMI_DISABLE_STATS

#include "bdvmi/statscollector.h"
#include "xendriver.h"
#include "xeneventmanager.h"
#include "xenvmevent_v3.h"
#include "xenvmevent_v4.h"
#include "xenvmevent_v5.h"
#include "xenvmevent_v7.h"
#include "bdvmi/logger.h"
#include <algorithm>
#include <chrono>
#include <deque>
#include <limits>
#include <vector>
#include <sys/mman.h>
#include <poll.h>
#include <errno.h>
#include <cstring>
#include <cstdlib>
#include <iomanip>
#include <stdexcept>

#define GLA_VALID( x ) ( x.u.mem_access.flags & MEM_ACCESS_GLA_VALID )
#define ACCESS_R( x )  ( x.u.mem_access.flags & MEM_ACCESS_R )
#define ACCESS_W( x )  ( x.u.mem_access.flags & MEM_ACCESS_W )
#define ACCESS_X( x )  ( x.u.mem_access.flags & MEM_ACCESS_X )

#ifndef HVMOP_TRAP_sw_exc
#define HVMOP_TRAP_sw_exc 6
#endif

/* From xen/include/asm-x86/x86-defns.h */
#define X86_CR4_PGE   0x00000080 /* enable global pages */
#define X86_CR4_SMEP  0x00100000 /* supervisor mode exec protection */
#define X86_CR4_SMAP  0x00200000 /* supervisor mode access protection */
#define X86_TRAP_INT3 3

namespace bdvmi {

namespace {

static bool parseEnvBool( const char *name, bool defaultValue )
{
	const char *v = std::getenv( name );
	if ( !v || !*v )
		return defaultValue;

	// Common truthy values.
	return ( 0 == std::strcmp( v, "1" ) ) || ( 0 == std::strcmp( v, "true" ) ) || ( 0 == std::strcmp( v, "TRUE" ) ) ||
	       ( 0 == std::strcmp( v, "yes" ) ) || ( 0 == std::strcmp( v, "YES" ) ) || ( 0 == std::strcmp( v, "on" ) ) ||
	       ( 0 == std::strcmp( v, "ON" ) );
}

static uint32_t parseEnvU32( const char *name, uint32_t defaultValue )
{
	const char *v = std::getenv( name );
	if ( !v || !*v )
		return defaultValue;

	char *end = nullptr;
	auto  x   = std::strtoul( v, &end, 10 );
	if ( end == v )
		return defaultValue;

	if ( x > std::numeric_limits<uint32_t>::max() )
		return std::numeric_limits<uint32_t>::max();

	return static_cast<uint32_t>( x );
}

static uint64_t nowMs()
{
	using clock = std::chrono::steady_clock;
	return std::chrono::duration_cast<std::chrono::milliseconds>( clock::now().time_since_epoch() ).count();
}

struct PageKey {
	uint16_t view{ 0 };
	uint64_t gfn{ 0 };
	uint8_t  access{ 0 };
};

static bool operator==( const PageKey &lhs, const PageKey &rhs )
{
	return lhs.view == rhs.view && lhs.gfn == rhs.gfn && lhs.access == rhs.access;
}

struct PageId {
	uint16_t view{ 0 };
	uint64_t gfn{ 0 };
};

static bool operator==( const PageId &lhs, const PageId &rhs )
{
	return lhs.view == rhs.view && lhs.gfn == rhs.gfn;
}

struct PageIdHash {
	size_t operator()( const PageId &key ) const
	{
		size_t h = std::hash<uint16_t>{}( key.view );
		h ^= std::hash<uint64_t>{}( key.gfn ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
		return h;
	}
};

struct PageKeyHash {
	size_t operator()( const PageKey &key ) const
	{
		size_t h = std::hash<uint16_t>{}( key.view );
		h ^= std::hash<uint64_t>{}( key.gfn ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
		h ^= std::hash<uint8_t>{}( key.access ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
		return h;
	}
};

static const char *accessToString( uint8_t access )
{
	if ( access == Driver::PAGE_EXECUTE )
		return "x";
	if ( access == Driver::PAGE_WRITE )
		return "w";
	if ( access == Driver::PAGE_READ )
		return "r";
	return "?";
}

static uint8_t packPerms( bool r, bool w, bool x )
{
	return static_cast<uint8_t>( ( r ? 1 : 0 ) | ( w ? 2 : 0 ) | ( x ? 4 : 0 ) );
}

static void unpackPerms( uint8_t perms, bool &r, bool &w, bool &x )
{
	r = !!( perms & 1 );
	w = !!( perms & 2 );
	x = !!( perms & 4 );
}

constexpr uint32_t kEptOptReasonAccessMask  = 0x7U;
constexpr uint32_t kEptOptReasonFamilyShift = 16U;
constexpr uint32_t kEptOptReasonSourceShift = 24U;
constexpr uint32_t kEptOptReasonFamilyMask  = 0xFFU << kEptOptReasonFamilyShift;
constexpr uint32_t kEptOptReasonSourceMask  = 0xFFU << kEptOptReasonSourceShift;

enum EptOptReasonSource : uint32_t {
	eptOptReasonSourceUnknown  = 0,
	eptOptReasonSourceHotExec  = 1,
	eptOptReasonSourceHotWrite = 2,
	eptOptReasonSourceHotRead  = 3,
};

enum EptOptReasonFamily : uint32_t {
	eptOptFamilyUnknown      = 0,
	eptOptFamilyInlineExec   = 1,
	eptOptFamilyGenericWrite = 3,
	eptOptFamilyGenericRead  = 4,
};

enum EptOptLifecycleMode : uint32_t {
	eptOptLifecycleStrict         = 0,
	eptOptLifecycleOneShot        = 1,
	eptOptLifecycleDeferredVerify = 2,
	eptOptLifecyclePeriodicOnly   = 3,
};

static uint32_t accessBitsFromPageAccess( uint8_t access )
{
	switch ( access ) {
		case Driver::PAGE_EXECUTE:
			return 0x4U;
		case Driver::PAGE_WRITE:
			return 0x2U;
		case Driver::PAGE_READ:
			return 0x1U;
		default:
			return 0U;
	}
}

static uint32_t defaultFamilyFromPageAccess( uint8_t access )
{
	switch ( access ) {
		case Driver::PAGE_EXECUTE:
			return eptOptFamilyInlineExec;
		case Driver::PAGE_WRITE:
			return eptOptFamilyGenericWrite;
		case Driver::PAGE_READ:
			return eptOptFamilyGenericRead;
		default:
			return eptOptFamilyUnknown;
	}
}

static const char *reasonSourceToString( uint32_t source )
{
	switch ( source ) {
		case eptOptReasonSourceHotExec:
			return "hot_exec";
		case eptOptReasonSourceHotWrite:
			return "hot_write";
		case eptOptReasonSourceHotRead:
			return "hot_read";
		default:
			return "unknown";
	}
}

static uint32_t composeDeferredVerifyReason( uint32_t vmEventFlags, uint8_t access, uint32_t source, uint32_t family )
{
	uint32_t accessBits = vmEventFlags & kEptOptReasonAccessMask;
	if ( accessBits == 0 )
		accessBits = accessBitsFromPageAccess( access );

	return accessBits | ( ( family & 0xFFU ) << kEptOptReasonFamilyShift ) |
	       ( ( source & 0xFFU ) << kEptOptReasonSourceShift );
}

} // namespace

class EptOptEngine {

public:
	struct Config {
		// Enable collection of telemetry counters & hot-page statistics. Kept OFF by default to ensure
		// "enable=false" has effectively zero overhead.
		bool telemetry{ false };

		// Gate for OPEN/REARM + deferred-verify (requires telemetry).
		bool enable{ false };

		// Dump telemetry periodically from tick(). Intended for development; production should export via daemon.
		bool dumpTelemetry{ false };

		// Sliding telemetry window.
		uint32_t slidingWindowMs{ 1000 };
		uint32_t topK{ 20 };
		uint32_t maxPagesTracked{ 8192 };

		// OPEN/REARM parameters (TA-DV style).
		uint32_t openWindowMs{ 200 };
		uint32_t hotExecWindowMs{ 50 };
		uint32_t hotWriteWindowMs{ 10 };
		uint32_t hotReadWindowMs{ 10 };
		uint32_t cooldownMs{ 500 };
		uint32_t hotGfnThreshold{ 200 };  // events/window
		uint32_t hotGfnEmergency{ 1000 }; // events/window

		// Budget for deferred verify callbacks executed on tick().
		uint32_t budgetMsPerTick{ 5 };
		uint32_t maxItemsPerTick{ 32 };

		// Auto policy (PoC): OPEN selected access when a page becomes hot.
		bool autoOpenExec{ true };
		bool autoOpenWrite{ false };
		bool autoOpenRead{ false };
	};

	explicit EptOptEngine( Driver &driver )
	    : driver_{ driver }
	{
		reloadConfigFromEnv_( true );
		windowStartMs_ = nowMs();
	}

	bool registerHookPage( uint16_t view, uint64_t gfn, uint32_t accessMask, uint32_t family, uint32_t mode )
	{
		const uint32_t maskedAccess = accessMask & kEptOptReasonAccessMask;
		if ( maskedAccess == 0U )
			return false;

		bool registered = false;
		if ( maskedAccess & 0x4U ) {
			registerContract_( PageKey{ view, gfn, Driver::PAGE_EXECUTE }, family, mode );
			registered = true;
		}
		if ( maskedAccess & 0x2U ) {
			registerContract_( PageKey{ view, gfn, Driver::PAGE_WRITE }, family, mode );
			registered = true;
		}
		if ( maskedAccess & 0x1U ) {
			registerContract_( PageKey{ view, gfn, Driver::PAGE_READ }, family, mode );
			registered = true;
		}

		return registered;
	}

	bool unregisterHookPage( uint16_t view, uint64_t gfn, uint32_t accessMask, uint32_t family, uint32_t mode )
	{
		const uint32_t maskedAccess = accessMask & kEptOptReasonAccessMask;
		if ( maskedAccess == 0U )
			return false;

		bool unregistered = false;
		if ( maskedAccess & 0x4U ) {
			unregisterContract_( PageKey{ view, gfn, Driver::PAGE_EXECUTE }, family, mode );
			unregistered = true;
		}
		if ( maskedAccess & 0x2U ) {
			unregisterContract_( PageKey{ view, gfn, Driver::PAGE_WRITE }, family, mode );
			unregistered = true;
		}
		if ( maskedAccess & 0x1U ) {
			unregisterContract_( PageKey{ view, gfn, Driver::PAGE_READ }, family, mode );
			unregistered = true;
		}

		return unregistered;
	}

	bool requestOpenExplicit( uint16_t view, uint64_t gfn, uint32_t accessMask, uint32_t windowMs, uint32_t reason,
	                          uint32_t familyHint )
	{
		reloadConfigFromEnv_( false );
		if ( !cfg_.enable )
			return false;

		const uint32_t maskedAccess = accessMask & kEptOptReasonAccessMask;
		if ( maskedAccess == 0U )
			return false;

		bool accepted = false;

		const auto openAccess = [&]( uint8_t pageAccess, bool openR, bool openW, bool openX ) {
			const uint32_t family = ( familyHint == 0U ) ? defaultFamilyFromPageAccess( pageAccess ) : familyHint;
			uint32_t       finalReason = reason;

			// Ensure reason has per-access bits + family/source even if caller supplied a partial tag.
			finalReason &= ~kEptOptReasonAccessMask;
			finalReason |= accessBitsFromPageAccess( pageAccess );
			if ( ( ( finalReason & kEptOptReasonFamilyMask ) >> kEptOptReasonFamilyShift ) == 0U )
				finalReason |= ( family & 0xFFU ) << kEptOptReasonFamilyShift;
			if ( ( ( finalReason & kEptOptReasonSourceMask ) >> kEptOptReasonSourceShift ) == 0U )
				finalReason |= ( eptOptReasonSourceUnknown & 0xFFU ) << kEptOptReasonSourceShift;

			accepted |= requestOpen_( PageKey{ view, gfn, pageAccess }, openR, openW, openX, finalReason, windowMs,
			                          DeferredVerifySample{} );
		};

		if ( maskedAccess & 0x4U )
			openAccess( Driver::PAGE_EXECUTE, /*openR=*/false, /*openW=*/false, /*openX=*/true );
		if ( maskedAccess & 0x2U )
			openAccess( Driver::PAGE_WRITE, /*openR=*/true, /*openW=*/true, /*openX=*/false );
		if ( maskedAccess & 0x1U )
			openAccess( Driver::PAGE_READ, /*openR=*/true, /*openW=*/false, /*openX=*/false );

		return accepted;
	}

	void onMemAccess( uint16_t view, uint64_t gfn, bool read, bool write, bool execute, uint32_t flags,
	                  uint32_t familyHint, const DeferredVerifySample &sample )
	{
		if ( !cfg_.telemetry )
			return;

		++eventsMemAccess_;

		if ( read )
			trackHotPage_( PageKey{ view, gfn, Driver::PAGE_READ } );
		if ( write )
			trackHotPage_( PageKey{ view, gfn, Driver::PAGE_WRITE } );
		if ( execute )
			trackHotPage_( PageKey{ view, gfn, Driver::PAGE_EXECUTE } );

		if ( !cfg_.enable )
			return;

		if ( execute && cfg_.autoOpenExec ) {
			PageKey key{ view, gfn, Driver::PAGE_EXECUTE };
			const uint32_t family = ( familyHint == 0 ) ? defaultFamilyFromPageAccess( key.access ) : familyHint;
			const uint32_t hotCount = hotCount_( key );
			if ( hotCount >= cfg_.hotGfnThreshold ) {
				const uint32_t windowMs = hotOpenWindowMsForSource_( eptOptReasonSourceHotExec );
				const bool accepted = requestOpen_(
				    key, /*openR=*/false, /*openW=*/false, /*openX=*/true,
				    composeDeferredVerifyReason( flags, key.access, eptOptReasonSourceHotExec, family ), windowMs,
				    sample );
				if ( accepted || hotCount == cfg_.hotGfnThreshold )
					logHotThresholdTrigger_( key, hotCount, family, eptOptReasonSourceHotExec, windowMs,
					                         accepted, sample );
			}
		} else if ( write && cfg_.autoOpenWrite ) {
			PageKey key{ view, gfn, Driver::PAGE_WRITE };
			const uint32_t family = ( familyHint == 0 ) ? defaultFamilyFromPageAccess( key.access ) : familyHint;
			const uint32_t hotCount = hotCount_( key );
			if ( hotCount >= cfg_.hotGfnThreshold ) {
				const uint32_t windowMs = hotOpenWindowMsForSource_( eptOptReasonSourceHotWrite );
				const bool accepted = requestOpen_(
				    key, /*openR=*/true, /*openW=*/true, /*openX=*/false,
				    composeDeferredVerifyReason( flags, key.access, eptOptReasonSourceHotWrite, family ), windowMs,
				    sample );
				if ( accepted || hotCount == cfg_.hotGfnThreshold )
					logHotThresholdTrigger_( key, hotCount, family, eptOptReasonSourceHotWrite, windowMs,
					                         accepted, sample );
			}
		} else if ( read && cfg_.autoOpenRead ) {
			PageKey key{ view, gfn, Driver::PAGE_READ };
			const uint32_t family = ( familyHint == 0 ) ? defaultFamilyFromPageAccess( key.access ) : familyHint;
			const uint32_t hotCount = hotCount_( key );
			if ( hotCount >= cfg_.hotGfnThreshold ) {
				const uint32_t windowMs = hotOpenWindowMsForSource_( eptOptReasonSourceHotRead );
				const bool accepted = requestOpen_(
				    key, /*openR=*/true, /*openW=*/false, /*openX=*/false,
				    composeDeferredVerifyReason( flags, key.access, eptOptReasonSourceHotRead, family ), windowMs,
				    sample );
				if ( accepted || hotCount == cfg_.hotGfnThreshold )
					logHotThresholdTrigger_( key, hotCount, family, eptOptReasonSourceHotRead, windowMs,
					                         accepted, sample );
			}
		}
	}

	void onSingleStep()
	{
		if ( !cfg_.telemetry )
			return;
		++eventsSingleStep_;
	}

	void onCrWrite()
	{
		if ( !cfg_.telemetry )
			return;
		++eventsCrWrite_;
	}

	// Called from the main event loop at a bounded cadence so REARM/deferred-verify progresses even under event storms.
	void tick( EventHandler *handler )
	{
		reloadConfigFromEnv_( false );

		if ( !cfg_.telemetry )
			return;

		const uint64_t now = nowMs();

		rotateTelemetryWindowIfNeeded_( now );

		bool permsChanged = false;
		if ( cfg_.enable ) {
			permsChanged = rearmExpiredOpenWindows_( now );
		}

		// Apply any EPT permission changes issued by rearmExpiredOpenWindows_().
		if ( permsChanged )
			driver_.flushPageProtections();

		if ( cfg_.enable )
			runDeferredVerifyQueue_( handler, now );

		if ( cfg_.enable )
			pruneIdlePages_();

		if ( cfg_.dumpTelemetry )
			dumpTelemetryIfNeeded_( now );
	}

private:
	enum class PageState : uint8_t {
		Armed,
		Open,
		Cooling,
	};

	struct PageEntry {
		PageState state{ PageState::Armed };
		uint8_t   armedPerms{ 0 };
		uint64_t  openDeadlineMs{ 0 };
		uint64_t  cooldownDeadlineMs{ 0 };
		bool      pendingVerify{ false };
		bool      verifyAgain{ false };
		uint32_t  lastReason{ 0 };
		DeferredVerifyContext deferredContext{};
	};

	struct VerifyTask {
		PageKey               key{};
		uint32_t              reason{ 0 };
		DeferredVerifyContext context{};
	};

	struct ContractEntry {
		uint32_t strictRefs{ 0 };
		std::unordered_map<uint64_t, uint32_t> familyModeRefs;
	};

private:
	static uint64_t contractFamilyModeKey_( uint32_t family, uint32_t mode )
	{
		return ( static_cast<uint64_t>( family ) << 32 ) | static_cast<uint64_t>( mode );
	}

	void updateBasePermsForPage_( const PageId &page )
	{
		const uint64_t gpa = ( page.gfn << XC::pageShift );
		bool           r = false, w = false, x = false;
		if ( driver_.getPageProtection( gpa, r, w, x, page.view ) )
			basePermsByPage_[page] = packPerms( r, w, x );
	}

	bool queryBasePermsForPage_( const PageId &page, uint8_t &perms ) const
	{
		const auto it = basePermsByPage_.find( page );
		if ( it == basePermsByPage_.end() )
			return false;

		perms = it->second;
		return true;
	}

	static void clearDeferredVerifyContext_( DeferredVerifyContext &context )
	{
		context = DeferredVerifyContext{};
	}

	static void recordDeferredVerifyContext_( DeferredVerifyContext &context, const DeferredVerifySample &sample )
	{
		if ( !sample.valid )
			return;

		if ( context.samples == 0U || !context.first.valid )
			context.first = sample;

		context.last = sample;
		if ( context.samples != std::numeric_limits<uint32_t>::max() )
			++context.samples;
	}

	void registerContract_( const PageKey &key, uint32_t family, uint32_t mode )
	{
		const PageId page{ key.view, key.gfn };
		++contractRefsByPage_[page];
		updateBasePermsForPage_( page );

		auto &entry = contracts_[key];
		const uint64_t fmKey = contractFamilyModeKey_( family, mode );
		++entry.familyModeRefs[fmKey];
		if ( mode == eptOptLifecycleStrict )
			++entry.strictRefs;
	}

	void unregisterContract_( const PageKey &key, uint32_t family, uint32_t mode )
	{
		const auto it = contracts_.find( key );
		if ( it == contracts_.end() )
			return;

		ContractEntry &entry = it->second;
		const uint64_t fmKey = contractFamilyModeKey_( family, mode );
		const auto refIt = entry.familyModeRefs.find( fmKey );
		bool removedRef = false;
		if ( refIt != entry.familyModeRefs.end() ) {
			if ( refIt->second > 1U )
				--refIt->second;
			else
				entry.familyModeRefs.erase( refIt );
			removedRef = true;
		}

		if ( removedRef && mode == eptOptLifecycleStrict && entry.strictRefs > 0U )
			--entry.strictRefs;

		if ( entry.familyModeRefs.empty() && entry.strictRefs == 0U )
			contracts_.erase( it );

		if ( removedRef ) {
			const PageId page{ key.view, key.gfn };
			const auto itRef = contractRefsByPage_.find( page );
			if ( itRef != contractRefsByPage_.end() ) {
				if ( itRef->second > 1U ) {
					--itRef->second;
					updateBasePermsForPage_( page );
				} else {
					contractRefsByPage_.erase( itRef );
					basePermsByPage_.erase( page );
				}
			}
		}
	}

	bool hasStrictContract_( const PageKey &key ) const
	{
		const auto it = contracts_.find( key );
		return it != contracts_.end() && it->second.strictRefs > 0U;
	}

	void reloadConfigFromEnv_( bool force )
	{
		const uint64_t now = nowMs();

		if ( !force && now < nextConfigReloadMs_ )
			return;

		nextConfigReloadMs_ = now + 500;

		Config newCfg = cfg_;

		// Runtime toggles for quick PoC testing. Default is disabled.
		newCfg.enable        = parseEnvBool( "BDVMI_EPT_OPT_ENABLE", newCfg.enable );
		newCfg.dumpTelemetry = parseEnvBool( "BDVMI_EPT_OPT_DUMP", newCfg.dumpTelemetry );
		newCfg.telemetry = parseEnvBool( "BDVMI_EPT_OPT_TELEMETRY", newCfg.enable || newCfg.dumpTelemetry );
		// OPEN/REARM and dumping imply telemetry, regardless of explicit settings.
		newCfg.telemetry = newCfg.telemetry || newCfg.enable || newCfg.dumpTelemetry;

		newCfg.openWindowMs     = parseEnvU32( "BDVMI_EPT_OPT_WINDOW_MS", newCfg.openWindowMs );
		newCfg.hotExecWindowMs  = parseEnvU32( "BDVMI_EPT_OPT_HOT_EXEC_WINDOW_MS", newCfg.hotExecWindowMs );
		newCfg.hotWriteWindowMs = parseEnvU32( "BDVMI_EPT_OPT_HOT_WRITE_WINDOW_MS", newCfg.hotWriteWindowMs );
		newCfg.hotReadWindowMs  = parseEnvU32( "BDVMI_EPT_OPT_HOT_READ_WINDOW_MS", newCfg.hotReadWindowMs );
		newCfg.cooldownMs       = parseEnvU32( "BDVMI_EPT_OPT_COOLDOWN_MS", newCfg.cooldownMs );
		newCfg.hotGfnThreshold  = parseEnvU32( "BDVMI_EPT_OPT_HOT_GFN_THRESHOLD", newCfg.hotGfnThreshold );
		newCfg.hotGfnEmergency  = parseEnvU32( "BDVMI_EPT_OPT_HOT_GFN_EMERGENCY", newCfg.hotGfnEmergency );
		newCfg.budgetMsPerTick  = parseEnvU32( "BDVMI_EPT_OPT_BUDGET_MS_PER_TICK", newCfg.budgetMsPerTick );
		newCfg.maxItemsPerTick  = parseEnvU32( "BDVMI_EPT_OPT_MAX_ITEMS_PER_TICK", newCfg.maxItemsPerTick );
		newCfg.topK             = parseEnvU32( "BDVMI_EPT_OPT_TOPK", newCfg.topK );
		newCfg.maxPagesTracked  = parseEnvU32( "BDVMI_EPT_OPT_MAX_PAGES", newCfg.maxPagesTracked );
		newCfg.slidingWindowMs  = parseEnvU32( "BDVMI_EPT_OPT_WINDOW_SLIDING_MS", newCfg.slidingWindowMs );

		newCfg.autoOpenExec  = parseEnvBool( "BDVMI_EPT_OPT_AUTO_OPEN_EXEC", newCfg.autoOpenExec );
		newCfg.autoOpenWrite = parseEnvBool( "BDVMI_EPT_OPT_AUTO_OPEN_WRITE", newCfg.autoOpenWrite );
		newCfg.autoOpenRead  = parseEnvBool( "BDVMI_EPT_OPT_AUTO_OPEN_READ", newCfg.autoOpenRead );

		// Safety on runtime disable: ensure any opened page is re-armed before turning the engine off.
		const bool wasEnabled = cfg_.enable;
		cfg_                  = newCfg;

		if ( wasEnabled && !cfg_.enable )
			forceRearmAllPages_();
	}

	uint32_t hotOpenWindowMsForSource_( uint32_t source ) const
	{
		switch ( source ) {
			case eptOptReasonSourceHotExec:
				return ( cfg_.hotExecWindowMs != 0U ) ? cfg_.hotExecWindowMs : cfg_.openWindowMs;
			case eptOptReasonSourceHotWrite:
				return ( cfg_.hotWriteWindowMs != 0U ) ? cfg_.hotWriteWindowMs : cfg_.openWindowMs;
			case eptOptReasonSourceHotRead:
				return ( cfg_.hotReadWindowMs != 0U ) ? cfg_.hotReadWindowMs : cfg_.openWindowMs;
			default:
				return cfg_.openWindowMs;
		}
	}

	void logHotThresholdTrigger_( const PageKey &key, uint32_t hotCount, uint32_t family, uint32_t source,
	                              uint32_t windowMs, bool accepted, const DeferredVerifySample &sample ) const
	{
		logger << INFO << "[ept-opt] hot-threshold"
		       << " view=" << std::dec << key.view
		       << " gfn=" << std::hex << std::showbase << key.gfn
		       << " access=" << accessToString( key.access )
		       << " hot_count=" << std::dec << hotCount
		       << " threshold=" << std::dec << cfg_.hotGfnThreshold
		       << " family=" << std::dec << family
		       << " source=" << reasonSourceToString( source )
		       << " window_ms=" << std::dec << windowMs
		       << " accepted=" << ( accepted ? 1 : 0 );

		if ( sample.valid )
			logger << " cpu=" << std::dec << sample.vcpu
			       << " rip=" << std::hex << std::showbase << sample.rip
			       << " cr3=" << std::hex << std::showbase << sample.cr3
			       << " gva=" << std::hex << std::showbase << sample.gva;

		logger << std::dec << std::flush;
	}

	void forceRearmAllPages_()
	{
		bool permsChanged = false;

		for ( auto &it : pages_ ) {
			const PageKey &key = it.first;
			PageEntry &    e   = it.second;

			if ( e.state != PageState::Open )
				continue;

			uint8_t rearmPerms = e.armedPerms;
			uint8_t basePerms  = 0;
			if ( queryBasePermsForPage_( PageId{ key.view, key.gfn }, basePerms ) )
				rearmPerms &= basePerms;

			bool r = false, w = false, x = false;
			unpackPerms( rearmPerms, r, w, x );
			const uint64_t gpa = ( key.gfn << XC::pageShift );
			if ( driver_.setPageProtection( gpa, r, w, x, key.view ) )
				permsChanged = true;
		}

			if ( permsChanged )
				driver_.flushPageProtections();

		for ( auto &it : pages_ ) {
			PageEntry &e         = it.second;
			e.state              = PageState::Armed;
			e.openDeadlineMs     = 0;
			e.cooldownDeadlineMs = 0;
			e.pendingVerify      = false;
			e.verifyAgain        = false;
			clearDeferredVerifyContext_( e.deferredContext );
		}

		verifyQueue_.clear();
		pages_.clear();
	}

		void pruneIdlePages_()
		{
			size_t removed = 0;
			for ( auto it = pages_.begin(); it != pages_.end(); ) {
				const PageEntry &e = it->second;
				if ( e.state == PageState::Armed && !e.pendingVerify && !e.verifyAgain ) {
					it = pages_.erase( it );
					++removed;
					continue;
				}
				++it;
			}

			pagesPruned_ += removed;
		}

		bool enqueueVerifyTask_( const VerifyTask &task, PageEntry *entry )
		{
			const size_t maxVerifyQueue =
			    std::max<size_t>( 128U, static_cast<size_t>( cfg_.maxPagesTracked ) * 2U );
			if ( verifyQueue_.size() >= maxVerifyQueue ) {
				++verifyQueueDropped_;
				if ( entry ) {
					entry->pendingVerify = false;
					entry->verifyAgain   = false;
					clearDeferredVerifyContext_( entry->deferredContext );
				}
				return false;
			}

			verifyQueue_.push_back( task );
			return true;
		}

	void trackHotPage_( const PageKey &key )
	{
		if ( hotPages_.size() < cfg_.maxPagesTracked || hotPages_.find( key ) != hotPages_.end() ) {
			++hotPages_[key];
		} else {
			// Best effort: cap memory growth. We still keep global counters and OPEN logic won't trigger for
			// newly-seen pages once cap is reached.
			++hotPagesDropped_;
		}
	}

	uint32_t hotCount_( const PageKey &key ) const
	{
		const auto it = hotPages_.find( key );
		return ( it == hotPages_.end() ? 0U : it->second );
	}

		void rotateTelemetryWindowIfNeeded_( uint64_t now )
		{
			if ( now < windowStartMs_ )
				return;

		if ( now - windowStartMs_ < cfg_.slidingWindowMs )
			return;

		// Rotate counters (cheap). hotPages_ is swapped out to release memory quickly.
		lastWindowMs_         = now - windowStartMs_;
		lastEventsMemAccess_  = eventsMemAccess_;
		lastEventsSingleStep_ = eventsSingleStep_;
		lastEventsCrWrite_    = eventsCrWrite_;
		lastHotPages_         = std::move( hotPages_ );
		lastHotPagesDropped_  = hotPagesDropped_;

		windowStartMs_    = now;
		eventsMemAccess_  = 0;
			eventsSingleStep_ = 0;
			eventsCrWrite_    = 0;
			hotPages_.clear();
			hotPagesDropped_ = 0;
			strictRejectBackoffUntilByPage_.clear();
		}

	void dumpTelemetryIfNeeded_( uint64_t now )
	{
		if ( now < nextDumpMs_ )
			return;

		nextDumpMs_ = now + 1000;

		if ( lastWindowMs_ == 0 )
			return;

		const double winSec = static_cast<double>( lastWindowMs_ ) / 1000.0;

			logger << INFO << "[ept-opt] window=" << lastWindowMs_ << "ms"
			       << " mem_access/s=" << static_cast<uint64_t>( lastEventsMemAccess_ / winSec )
			       << " singlestep/s=" << static_cast<uint64_t>( lastEventsSingleStep_ / winSec )
			       << " crwrite/s=" << static_cast<uint64_t>( lastEventsCrWrite_ / winSec )
			       << " tracked_pages=" << lastHotPages_.size()
			       << " dropped_pages=" << lastHotPagesDropped_
			       << " open_state_pages=" << pages_.size()
			       << " contract_pages=" << contracts_.size()
			       << " verify_queue=" << verifyQueue_.size()
			       << " pruned_pages=" << pagesPruned_
			       << " dropped_verify=" << verifyQueueDropped_
			       << " rejected_open_strict=" << openRejectedStrict_
			       << " rejected_open_capacity=" << openRejectedCapacity_ << std::flush;

		if ( lastHotPages_.empty() )
			return;

		std::vector<std::pair<PageKey, uint32_t>> v;
		v.reserve( lastHotPages_.size() );
		for ( const auto &it : lastHotPages_ )
			v.emplace_back( it.first, it.second );

		const auto k = std::min<size_t>( cfg_.topK, v.size() );
		std::partial_sort( v.begin(), v.begin() + k, v.end(),
		                   []( const auto &a, const auto &b ) { return a.second > b.second; } );

		for ( size_t i = 0; i < k; ++i ) {
			logger << INFO << "[ept-opt] hot[" << i << "] view=" << v[i].first.view
			       << " gfn=" << std::hex << std::showbase << v[i].first.gfn << std::dec
			       << " access=" << accessToString( v[i].first.access )
			       << " events=" << v[i].second << std::flush;
		}
	}

		bool requestOpen_( const PageKey &key, bool openR, bool openW, bool openX, uint32_t finalReason,
		                   uint32_t windowMsOverride, const DeferredVerifySample &sample )
		{
				if ( hasStrictContract_( key ) ) {
					const uint64_t now = nowMs();
					const uint64_t backoffMs =
					    static_cast<uint64_t>( std::max<uint32_t>( cfg_.slidingWindowMs, cfg_.cooldownMs ) );

					const auto it = strictRejectBackoffUntilByPage_.find( key );
					if ( it == strictRejectBackoffUntilByPage_.end() || now >= it->second ) {
						++openRejectedStrict_;
						strictRejectBackoffUntilByPage_[key] = now + backoffMs;
					}
					return false;
				}

			const auto existing = pages_.find( key );

			if ( existing == pages_.end() ) {
				pruneIdlePages_();
				if ( pages_.size() >= cfg_.maxPagesTracked ) {
					++openRejectedCapacity_;
					return false;
				}
			}

		// Avoid oscillations.
		if ( existing != pages_.end() &&
		     ( existing->second.state == PageState::Open || existing->second.state == PageState::Cooling ) )
			return false;

		// Emergency local fuse: don't keep opening the same page forever in a storm.
		const auto cnt = hotCount_( key );
		if ( cnt >= cfg_.hotGfnEmergency )
			return false;

		const uint64_t gpa = ( key.gfn << XC::pageShift );

		bool r0 = false, w0 = false, x0 = false;
		if ( !driver_.getPageProtection( gpa, r0, w0, x0, key.view ) )
			return false;

		bool r1 = r0, w1 = w0, x1 = x0;
		if ( openR )
			r1 = true;
		if ( openW ) {
			w1 = true;
			r1 = true; // EPT cannot be W without R.
		}
		if ( openX )
			x1 = true;

		if ( !driver_.setPageProtection( gpa, r1, w1, x1, key.view ) )
			return false;

		auto &e = pages_[key];
		if ( !e.pendingVerify )
			clearDeferredVerifyContext_( e.deferredContext );

		recordDeferredVerifyContext_( e.deferredContext, sample );
		if ( e.pendingVerify )
			e.verifyAgain = true;

		const uint32_t openWindowMs = ( windowMsOverride != 0U ) ? windowMsOverride : cfg_.openWindowMs;
		e.armedPerms         = packPerms( r0, w0, x0 ); // OPEN-time snapshot; always safe for REARM.
		e.state              = PageState::Open;
		e.openDeadlineMs     = nowMs() + openWindowMs;
		e.cooldownDeadlineMs = 0;
		e.lastReason         = finalReason;
		return true;
	}

	bool rearmExpiredOpenWindows_( uint64_t now )
	{
		bool permsChanged = false;

		for ( auto &it : pages_ ) {
			const PageKey &key = it.first;
			PageEntry &    e   = it.second;

			if ( e.state != PageState::Open )
				continue;

			if ( now < e.openDeadlineMs )
				continue;

			uint8_t rearmPerms = e.armedPerms;
			uint8_t basePerms  = 0;
			if ( queryBasePermsForPage_( PageId{ key.view, key.gfn }, basePerms ) )
				rearmPerms &= basePerms;

			bool r = false, w = false, x = false;
			unpackPerms( rearmPerms, r, w, x );

			const uint64_t gpa = ( key.gfn << XC::pageShift );

			if ( !driver_.setPageProtection( gpa, r, w, x, key.view ) )
				continue;

			permsChanged = true;

			e.state              = PageState::Cooling;
			e.openDeadlineMs     = 0;
				e.cooldownDeadlineMs = now + cfg_.cooldownMs;

				if ( !e.pendingVerify ) {
					e.pendingVerify = true;
					const VerifyTask task{ key, e.lastReason, e.deferredContext };
					const bool queued = enqueueVerifyTask_( task, &e );
					if ( queued )
						clearDeferredVerifyContext_( e.deferredContext );
				} else {
					e.verifyAgain = true;
				}
		}

		// Clear cooling states opportunistically (no external effects).
		for ( auto &it : pages_ ) {
			PageEntry &e = it.second;
			if ( e.state == PageState::Cooling && now >= e.cooldownDeadlineMs ) {
				e.state              = PageState::Armed;
				e.cooldownDeadlineMs = 0;
			}
		}

		return permsChanged;
	}

	void runDeferredVerifyQueue_( EventHandler *handler, uint64_t now )
	{
		if ( !handler )
			return;

		const uint64_t start = now;
		uint32_t       done  = 0;

		while ( !verifyQueue_.empty() ) {
			if ( done >= cfg_.maxItemsPerTick )
				break;

			const uint64_t elapsed = nowMs() - start;
			if ( elapsed >= cfg_.budgetMsPerTick )
				break;

			const VerifyTask t = verifyQueue_.front();
			verifyQueue_.pop_front();

			// Fire callback (introcore/daemon decides what "verify" means).
			handler->handleDeferredVerify( t.key.view, t.key.gfn, t.reason, t.context );
			++done;

			// Mark as no longer pending; best effort if entry is still present.
				auto it = pages_.find( t.key );
				if ( it != pages_.end() ) {
					if ( it->second.verifyAgain ) {
						it->second.verifyAgain = false;
						it->second.pendingVerify = true;
						const VerifyTask nextTask{ t.key, it->second.lastReason, it->second.deferredContext };
						const bool       queued = enqueueVerifyTask_( nextTask, &it->second );
						if ( queued )
							clearDeferredVerifyContext_( it->second.deferredContext );
					} else {
						it->second.pendingVerify = false;
						clearDeferredVerifyContext_( it->second.deferredContext );
					}
				}
			}
	}

private:
	Driver &driver_;
	Config  cfg_{};
	uint64_t nextConfigReloadMs_{ 0 };

	// Sliding-window telemetry.
	uint64_t windowStartMs_{ 0 };
	uint64_t lastWindowMs_{ 0 };

	uint64_t eventsMemAccess_{ 0 };
	uint64_t eventsSingleStep_{ 0 };
	uint64_t eventsCrWrite_{ 0 };

	uint64_t lastEventsMemAccess_{ 0 };
	uint64_t lastEventsSingleStep_{ 0 };
	uint64_t lastEventsCrWrite_{ 0 };

	std::unordered_map<PageKey, uint32_t, PageKeyHash> hotPages_;
	uint32_t                                           hotPagesDropped_{ 0 };

	std::unordered_map<PageKey, uint32_t, PageKeyHash> lastHotPages_;
	uint32_t                                           lastHotPagesDropped_{ 0 };

	uint64_t nextDumpMs_{ 0 };

		// OPEN/REARM state & deferred verify queue.
			std::unordered_map<PageKey, PageEntry, PageKeyHash> pages_;
			std::deque<VerifyTask>                             verifyQueue_;
			std::unordered_map<PageKey, ContractEntry, PageKeyHash> contracts_;
			std::unordered_map<PageKey, uint64_t, PageKeyHash>      strictRejectBackoffUntilByPage_;
			std::unordered_map<PageId, uint32_t, PageIdHash>          contractRefsByPage_;
			std::unordered_map<PageId, uint8_t, PageIdHash>           basePermsByPage_;
			uint64_t                                           pagesPruned_{ 0 };
		uint64_t                                           verifyQueueDropped_{ 0 };
		uint64_t                                           openRejectedStrict_{ 0 };
		uint64_t                                           openRejectedCapacity_{ 0 };
};

XenEventManager::XenEventManager( XenDriver &driver, sig_atomic_t &sigStop )
    : EventManager{ sigStop }
    , driver_{ driver }
    , xc_{ driver_.nativeHandle() }
    , domain_{ static_cast<domid_t>( driver.id() ) }
    , eptOpt_{ std::make_unique<EptOptEngine>( driver_ ) }
{
	initXenStore();

#ifndef DISABLE_MEM_EVENT
	if ( driver_.altp2mEnabled() ) {
		if ( xc_.monitorSinglestep( domain_, 1 ) < 0 ) {
			cleanup();
			throw std::runtime_error( "Could not enable singlestep monitoring" );
		}

		if ( xc_.monitorEmulUnimplemented && xc_.monitorEmulUnimplemented( domain_, 1 ) == 0 )
			handleEmulUnimplemented_ = true;
		else {
			xc_.monitorSinglestep( domain_, 0 );
			cleanup();
			throw std::runtime_error( "Could not enable unimplemented instruction monitoring" );
		}
	}

	initMemAccess();

	if ( xc_.monitorInguestPagefault )
		if ( xc_.monitorInguestPagefault( domain_, 1 ) != 0 )
			logger << ERROR << "Failed to enable filtering out of page-walk-caused vm_events" << std::flush;

#endif // DISABLE_MEM_EVENT

	logger << INFO << "Running on Xen " << xc_.version << std::flush;

#ifdef DEBUG_DUMP_EVENTS
	std::string eventsFile = "/tmp/" + driver.uuid() + ".events";
	eventsFile_.open( eventsFile.c_str(), std::ios_base::out | std::ios_base::trunc );
#endif
}

XenEventManager::~XenEventManager()
{
	handler( nullptr );
	stop();

	disableVMCALLEvents();
	disableBreakpointEvents();

	// cleanup events
	try {
		constexpr int CLEANUP_TRIES = 10;

		// Loop until no more events are found in CLEANUP_TRIES ...
		do {
			foundEvents_ = false;

			for ( int i = 0; i < CLEANUP_TRIES; ++i )
				waitForEvents();

		} while ( foundEvents_ );

		// ... then one more batch just for safety.
		for ( int i = 0; i < CLEANUP_TRIES; ++i )
			waitForEvents();
	} catch ( const std::exception &e ) {
		logger << WARNING << e.what() << std::flush;
	} catch ( ... ) {
		// std::runtime_errors not allowed to escape destructors
	}

	cleanup();
}

void XenEventManager::cleanup()
{
#ifndef DISABLE_MEM_EVENT
	/*
	unsigned int cpus = 0;
	driver_.cpuCount( cpus );

	for ( unsigned int vcpu = 0; vcpu < cpus; ++vcpu )
	        xc_.domainDebugControl( domain_, vcpu, XEN_DOMCTL_DEBUG_OP_SINGLE_STEP_OFF );
	*/

	if ( xc_.monitorInguestPagefault )
		xc_.monitorInguestPagefault( domain_, 0 );

	/* Tear down domain xenaccess in Xen */
	if ( ringPage_ )
		munmap( ringPage_, XC::pageSize );

	if ( memAccessOn_ )
		xc_.monitorDisable( domain_ );

	// Unbind VIRQ
	if ( evtchnBindOn_ )
		xc_.evtchnUnbind( xce_, port_ );

	if ( evtchnOn_ )
		xc_.evtchnClose( xce_ );

	if ( handleEmulUnimplemented_ ) {
		xc_.monitorSinglestep( domain_, 0 );
		xc_.monitorEmulUnimplemented( domain_, 0 );
	}
#endif // DISABLE_MEM_EVENT

	xs_.unwatch( "@releaseDomain", watchToken_ );
	xs_.unwatch( watchToken_, watchToken_ );
	xs_.unwatch( controlXenStorePath_, watchToken_ );
	xs_.rm( XS::xbtNull, controlXenStorePath_ );

	switch ( vmEventInterfaceVersion_ ) {
		case 7:
			delete static_cast<vm_event_v7_back_ring_t *>( backRing_ );
			break;
		case 5:
			delete static_cast<vm_event_v5_back_ring_t *>( backRing_ );
			break;
		case 4:
			delete static_cast<vm_event_v4_back_ring_t *>( backRing_ );
			break;
		default:
			delete static_cast<vm_event_v3_back_ring_t *>( backRing_ );
	}
}

bool XenEventManager::enableMsrEventsImpl( unsigned int msr )
{
	return ( xc_.monitorMovToMsr( domain_, msr, 1, true ) == 0 );
}

bool XenEventManager::disableMsrEventsImpl( unsigned int msr )
{
	return ( xc_.monitorMovToMsr( domain_, msr, 0, true ) == 0 );
}

bool XenEventManager::setCrEvents( unsigned int cr, bool enable )
{
	uint16_t index;
	bool     retval;
	bool     sync    = true;
	uint64_t bitmask = 0;

	switch ( cr ) {
		case 0:
			index = VM_EVENT_X86_CR0;
			break;
		case 4:
			index   = VM_EVENT_X86_CR4;
			// Keep CR4 protection on SMEP/SMAP while excluding VMXE, which is the
			// bit observed diverging between CR4 actual/shadow in Xen crash logs.
			bitmask = X86_CR4_PGE | X86_CR4_SMEP | X86_CR4_SMAP;
			break;
		case 3:
			index = VM_EVENT_X86_CR3;
			break;
		default:
			return false; // Unsupported CR index
	}

	retval = xc_.monitorWriteCtrlreg( domain_, index, enable, sync, bitmask, 1 );

	if ( retval ) {
		logger << ERROR << "[Xen events] could not set up CR" << cr << " event handler" << std::flush;
		return false;
	}

	return true;
}

bool XenEventManager::enableCrEventsImpl( unsigned int cr )
{
	return setCrEvents( cr, true );
}

bool XenEventManager::disableCrEventsImpl( unsigned int cr )
{
	return setCrEvents( cr, false );
}

bool XenEventManager::enableXSETBVEventsImpl()
{
	return ( xc_.monitorWriteCtrlreg( domain_, VM_EVENT_X86_XCR0, 1, 1, 0, 1 ) == 0 );
}

bool XenEventManager::disableXSETBVEventsImpl()
{
	return ( xc_.monitorWriteCtrlreg( domain_, VM_EVENT_X86_XCR0, 0, 1, 0, 1 ) == 0 );
}

bool XenEventManager::enableBreakpointEventsImpl()
{
	return ( xc_.monitorSoftwareBreakpoint( domain_, 1 ) == 0 );
}

bool XenEventManager::disableBreakpointEventsImpl()
{
	return ( xc_.monitorSoftwareBreakpoint( domain_, 0 ) == 0 );
}

bool XenEventManager::enableVMCALLEventsImpl()
{
	return ( xc_.monitorGuestRequest( domain_, true, true, true ) == 0 );
}

bool XenEventManager::disableVMCALLEventsImpl()
{
	return ( xc_.monitorGuestRequest( domain_, false, true, true ) == 0 );
}

bool XenEventManager::enableDescriptorEventsImpl()
{
	if ( !driver_.dtrEventsSupported() ) {
		logger << WARNING << "Descriptor access events support not available!" << std::flush;
		return false;
	}

	return ( xc_.monitorDescriptorAccess( domain_, true ) == 0 );
}

bool XenEventManager::disableDescriptorEventsImpl()
{
	if ( !driver_.dtrEventsSupported() ) {
		logger << WARNING << "Descriptor access events support not available!" << std::flush;
		return false;
	}

	return ( xc_.monitorDescriptorAccess( domain_, false ) == 0 );
}

void copySegmentRegisters( Registers &regs, const vm_event_request_v3_t &req )
{
	regs.cs_arbytes = req.data.regs.x86.cs_arbytes;
}

// Xen's vm_event_regs_x86 layout differs across versions:
// - older layouts expose `cs_arbytes`
// - newer ones expose a selector reg `cs` with `.ar` (see vm_event_regs_x86_v4)
// Use SFINAE to pick the available field without hardcoding Xen versions.
template <typename X86Regs> static inline auto getCsArbytes( const X86Regs &x86 ) -> decltype( x86.cs_arbytes )
{
	return x86.cs_arbytes;
}

template <typename X86Regs> static inline auto getCsArbytes( const X86Regs &x86 ) -> decltype( x86.cs.ar )
{
	return x86.cs.ar;
}

void copySegmentRegisters( Registers &regs, const vm_event_request_v4_t &req )
{
	regs.cs_arbytes = static_cast<uint32_t>( getCsArbytes( req.data.regs.x86 ) );
}

void copySegmentRegisters( Registers &regs, const vm_event_request_v5_t &req )
{
	regs.cs_arbytes = static_cast<uint32_t>( getCsArbytes( req.data.regs.x86 ) );
}

void copySegmentRegisters( Registers &regs, const vm_event_request_v7_t &req )
{
	regs.cs_arbytes = static_cast<uint32_t>( getCsArbytes( req.data.regs.x86 ) );
}

template <typename Request> inline void copyRegisters( Registers &regs, const Request &req )
{
	regs.sysenter_cs  = req.data.regs.x86.sysenter_cs;
	regs.sysenter_esp = req.data.regs.x86.sysenter_esp;
	regs.sysenter_eip = req.data.regs.x86.sysenter_eip;
	regs.msr_efer     = req.data.regs.x86.msr_efer;
	regs.msr_star     = req.data.regs.x86.msr_star;
	regs.msr_lstar    = req.data.regs.x86.msr_lstar;
	regs.fs_base      = req.data.regs.x86.fs_base;
	regs.gs_base      = req.data.regs.x86.gs_base;
	/*
	regs.idtr_base    = req.data.regs.x86.idtr_base;
	regs.idtr_limit   = req.data.regs.x86.idtr_limit;
	regs.gdtr_base    = req.data.regs.x86.gdtr_base;
	regs.gdtr_limit   = req.data.regs.x86.gdtr_limit;
	*/
	regs.rflags = req.data.regs.x86.rflags;
	regs.rax    = req.data.regs.x86.rax;
	regs.rcx    = req.data.regs.x86.rcx;
	regs.rdx    = req.data.regs.x86.rdx;
	regs.rbx    = req.data.regs.x86.rbx;
	regs.rsp    = req.data.regs.x86.rsp;
	regs.rbp    = req.data.regs.x86.rbp;
	regs.rsi    = req.data.regs.x86.rsi;
	regs.rdi    = req.data.regs.x86.rdi;
	regs.r8     = req.data.regs.x86.r8;
	regs.r9     = req.data.regs.x86.r9;
	regs.r10    = req.data.regs.x86.r10;
	regs.r11    = req.data.regs.x86.r11;
	regs.r12    = req.data.regs.x86.r12;
	regs.r13    = req.data.regs.x86.r13;
	regs.r14    = req.data.regs.x86.r14;
	regs.r15    = req.data.regs.x86.r15;
	regs.rip    = req.data.regs.x86.rip;
	regs.cr0    = req.data.regs.x86.cr0;
	regs.cr2    = req.data.regs.x86.cr2;
	regs.cr3    = req.data.regs.x86.cr3;
	regs.cr4    = req.data.regs.x86.cr4;

	copySegmentRegisters( regs, req );

	int32_t x86Mode = XenDriver::guestX86Mode( regs );

	switch ( x86Mode ) {
		case 2:
			regs.guest_x86_mode = Registers::CS_TYPE_16;
			break;
		case 4:
			regs.guest_x86_mode = Registers::CS_TYPE_32;
			break;
		case 8:
			regs.guest_x86_mode = Registers::CS_TYPE_64;
			break;
		default:
			regs.guest_x86_mode = Registers::ERROR;
			break;
	}
}

template <typename Request> static bool vmEventRegsSane( const Request &req )
{
	const auto &x86 = req.data.regs.x86;

	// CR0/CR4 are architecturally 32-bit on x86; upper bits must be zero.
	if ( ( x86.cr0 >> 32 ) != 0 || ( x86.cr4 >> 32 ) != 0 )
		return false;

	// All-zero snapshots can be reported for unavailable/offline VCPUs.
	if ( x86.rip == 0 && x86.cr0 == 0 && x86.cr3 == 0 && x86.cr4 == 0 && x86.rflags == 0 )
		return false;

	return true;
}

static bool regsSane( const Registers &regs )
{
	if ( ( regs.cr0 >> 32 ) != 0 || ( regs.cr4 >> 32 ) != 0 )
		return false;

	if ( regs.rip == 0 && regs.cr0 == 0 && regs.cr3 == 0 && regs.cr4 == 0 && regs.rflags == 0 )
		return false;

	return true;
}

template <typename Request>
static bool copyRegistersWithFallback( const Request &req, XenDriver &driver, Registers &regs, const char *where )
{
	copyRegisters( regs, req );
	if ( vmEventRegsSane( req ) && regsSane( regs ) )
		return true;

	Registers fallback;
	if ( !driver.registers( req.vcpu_id, fallback ) || !regsSane( fallback ) ) {
		static uint64_t lastDropLogMs = 0;
		const uint64_t  now           = nowMs();
		if ( now - lastDropLogMs > 2000 ) {
			logger << WARNING << "Dropping " << where << " event due to invalid register snapshot (vcpu "
			       << req.vcpu_id << ", rip=0x" << std::hex << req.data.regs.x86.rip << ", cr0=0x"
			       << req.data.regs.x86.cr0 << ", cr3=0x" << req.data.regs.x86.cr3 << ", cr4=0x"
			       << req.data.regs.x86.cr4 << ")" << std::flush;
			lastDropLogMs = now;
		}
		return false;
	}

	static uint64_t lastFallbackLogMs = 0;
	const uint64_t  now               = nowMs();
	if ( now - lastFallbackLogMs > 5000 ) {
		logger << WARNING << "Using fallback register snapshot for " << where << " (vcpu " << req.vcpu_id << ")"
		       << std::flush;
		lastFallbackLogMs = now;
	}

	regs = fallback;
	return true;
}

template <typename Response> void XenEventManager::setRegisters( Response &rsp )
{
	XenDriver::DelayedWrite &dw = driver_.delayedWrite();

	if ( !dw.pending_ )
		return;

	rsp.data.regs.x86.rflags = dw.registers_.rflags;
	rsp.data.regs.x86.rax    = dw.registers_.rax;
	rsp.data.regs.x86.rcx    = dw.registers_.rcx;
	rsp.data.regs.x86.rdx    = dw.registers_.rdx;
	rsp.data.regs.x86.rbx    = dw.registers_.rbx;
	rsp.data.regs.x86.rsp    = dw.registers_.rsp;
	rsp.data.regs.x86.rbp    = dw.registers_.rbp;
	rsp.data.regs.x86.rsi    = dw.registers_.rsi;
	rsp.data.regs.x86.rdi    = dw.registers_.rdi;
	rsp.data.regs.x86.r8     = dw.registers_.r8;
	rsp.data.regs.x86.r9     = dw.registers_.r9;
	rsp.data.regs.x86.r10    = dw.registers_.r10;
	rsp.data.regs.x86.r11    = dw.registers_.r11;
	rsp.data.regs.x86.r12    = dw.registers_.r12;
	rsp.data.regs.x86.r13    = dw.registers_.r13;
	rsp.data.regs.x86.r14    = dw.registers_.r14;
	rsp.data.regs.x86.r15    = dw.registers_.r15;

	rsp.data.regs.x86.rip = dw.registers_.rip;

	if ( xc_.version != Version( 4, 6 ) || xc_.isXenServer )
		rsp.flags |= VM_EVENT_FLAG_SET_REGISTERS;
	else
		logger << WARNING << "VM_EVENT_FLAG_SET_REGISTERS is not available, try a newer Xen!" << std::flush;

	dw.pending_ = false;
}

void XenEventManager::waitForEvents()
{
	switch ( vmEventInterfaceVersion_ ) {
		case 7:
			return waitForEventsByVMEventVersion<vm_event_request_v7_t, vm_event_response_v7_t,
			                                     vm_event_v7_back_ring_t>();
		case 5:
			return waitForEventsByVMEventVersion<vm_event_request_v5_t, vm_event_response_v5_t,
			                                     vm_event_v5_back_ring_t>();
		case 4:
			return waitForEventsByVMEventVersion<vm_event_request_v4_t, vm_event_response_v4_t,
			                                     vm_event_v4_back_ring_t>();
		default:
			return waitForEventsByVMEventVersion<vm_event_request_v3_t, vm_event_response_v3_t,
			                                     vm_event_v3_back_ring_t>();
	}
}

template <typename Request, typename Response, typename Ring> void XenEventManager::waitForEventsByVMEventVersion()
{
	EventHandler *h            = handler();
	bool          shuttingDown = false;

	for ( ;; ) {
		waitForEventOrTimeout( 100 );
		if ( eptOpt_ )
			eptOpt_->tick( h );

		if ( sigStop_ )
			stop();

		if ( stop_ )
			shuttingDown = true;

#ifndef DISABLE_MEM_EVENT
		Request  req;
		Response rsp;

		int events = 0;
		constexpr int kTickStrideEvents = 64;

		while ( RING_HAS_UNCONSUMED_REQUESTS( static_cast<Ring *>( backRing_ ) ) ) {
			getRequest<Request, Ring>( req );

#ifdef DEBUG_DUMP_EVENTS
			eventsFile_.write( ( const char * )&req, sizeof( req ) );
#endif
			++events;
			foundEvents_ = true;

			StatsCounter counter( "eventCount" );

			memset( &rsp, 0, sizeof( rsp ) );

			rsp.vcpu_id       = req.vcpu_id;
			rsp.flags         = req.flags & ~VM_EVENT_FLAG_ALTERNATE_P2M;
			rsp.reason        = req.reason;
			rsp.altp2m_idx    = req.altp2m_idx;
			rsp.data.regs.x86 = req.data.regs.x86;

			rsp.version            = req.version;
			rsp.u.mem_access.flags = req.u.mem_access.flags;

			driver_.enableCache( req.vcpu_id );
			driver_.enableP2mIdxCache( req.vcpu_id, req.altp2m_idx );

			if ( h )
				h->runPreEvent();

			bool skip = false;

			switch ( req.reason ) {
				case VM_EVENT_REASON_MEM_ACCESS:
					handleMemAccess( req, rsp, skip );
					break;

				case VM_EVENT_REASON_SINGLESTEP: {
					StatsCounter counter2( "eventsSingleStep" );
					if ( eptOpt_ )
						eptOpt_->onSingleStep();

					rsp.flags |= VM_EVENT_FLAG_ALTERNATE_P2M | VM_EVENT_FLAG_TOGGLE_SINGLESTEP;

					auto it = singlestepP2mIdx.find( req.vcpu_id );

					if ( handleEmulUnimplemented_ && it != singlestepP2mIdx.end() )
						rsp.altp2m_idx = it->second;
					else {
						logger << ERROR << "Could not find the saved altp2m index for vcpu "
						       << req.vcpu_id << std::flush;
						stop();
					}

					break;
				}

				case VM_EVENT_REASON_WRITE_CTRLREG:
					handleCrWrite( req, rsp );
					break;

				case VM_EVENT_REASON_MOV_TO_MSR:
					handleMsrWrite( req, rsp );
					break;

				case VM_EVENT_REASON_GUEST_REQUEST: {
					StatsCounter counter2( "eventsGuestRequest" );

					if ( h ) {
						Registers regs;
						if ( !copyRegistersWithFallback( req, driver_, regs, "guest-request" ) )
							break;

						h->handleVMCALL( req.vcpu_id, regs );
					}

					break;
				}

				case VM_EVENT_REASON_SOFTWARE_BREAKPOINT:
					handleBreakpoint( req );
					break;

				case VM_EVENT_REASON_INTERRUPT:
					if ( h ) {
						Registers regs;
						if ( !copyRegistersWithFallback( req, driver_, regs, "interrupt" ) )
							break;

						h->handleInterrupt( req.vcpu_id, regs, req.u.interrupt.x86.vector,
						                    req.u.interrupt.x86.error_code,
						                    req.u.interrupt.x86.cr2 );
					}

					break;

				case VM_EVENT_REASON_DESCRIPTOR_ACCESS:
					handleDescriptorWrite( req, rsp, skip );
					break;

				case VM_EVENT_REASON_EMUL_UNIMPLEMENTED: {
					StatsCounter counter2( "emulUnimplemented" );

					if ( handleEmulUnimplemented_ && req.flags & VM_EVENT_FLAG_ALTERNATE_P2M ) {
						rsp.flags = req.flags | VM_EVENT_FLAG_TOGGLE_SINGLESTEP;
						rsp.flags &= ~VM_EVENT_FLAG_EMULATE;
						rsp.altp2m_idx                = 0;
						singlestepP2mIdx[req.vcpu_id] = req.altp2m_idx;
					}

					break;
				}

				default:
					// unknown reason code
					break;
			}

			if ( driver_.pendingInjection( req.vcpu_id ) ) {
				if ( xc_.version >= Version( 4, 9 ) || xc_.isXenServer )
					rsp.flags |= VM_EVENT_FLAG_GET_NEXT_INTERRUPT;
				else
					logger << WARNING
					       << "VM_EVENT_FLAG_GET_NEXT_INTERRUPT is not available, try a newer Xen!"
					       << std::flush;
				driver_.clearInjection( req.vcpu_id );
			}

			if ( !skip )
				setRegisters( rsp );

			driver_.flushPageProtections();

			if ( h )
				h->runPostEvent();

			driver_.disableP2mIdxCache( req.vcpu_id );
			driver_.disableCache();

			/* Put the page info on the ring */
			putResponse<Response, Ring>( rsp );
			resumePage();

			if ( eptOpt_ && ( events % kTickStrideEvents ) == 0 )
				eptOpt_->tick( h );
		}

// if ( events )
//	resumePage();
#endif // DISABLE_MEM_EVENT

		if ( shuttingDown )
			return;
	}
}

template <typename Request, typename Response>
void XenEventManager::handleMemAccess( const Request &req, Response &rsp, bool &skip )
{
	uint64_t        gva             = 0;
	const bool      read            = ( ACCESS_R( req ) != 0 );
	const bool      write           = ( ACCESS_W( req ) != 0 );
	const bool      execute         = ( ACCESS_X( req ) != 0 );
	const bool      gptFault        = req.u.mem_access.flags & MEM_ACCESS_FAULT_IN_GPT;
	HVAction        action          = NONE;
	unsigned short  instructionSize = 0;
	EventHandler *  h               = handler();
	Registers       regs;
	EmulatorContext emulatorCtx;

	StatsCounter counter( "eventsMemAccess" );

	rsp.flags |= VM_EVENT_FLAG_EMULATE;
	rsp.u.mem_access.gfn = req.u.mem_access.gfn;

	if ( !h )
		return;

	if ( !copyRegistersWithFallback( req, driver_, regs, "mem-access" ) )
		return;

	if ( GLA_VALID( req ) )
		gva = req.u.mem_access.gla;

	uint64_t gpa = ( req.u.mem_access.gfn << XC::pageShift ) + req.u.mem_access.offset;

	h->handlePageFault( req.vcpu_id, regs, gpa, gva, req.altp2m_idx, read, write, execute, gptFault, action, emulatorCtx,
	                    instructionSize );

	if ( eptOpt_ ) {
		uint32_t familyHint = 0;
		DeferredVerifySample sample;
		sample.valid = true;
		sample.vcpu  = req.vcpu_id;
		sample.rip   = regs.rip;
		sample.cr3   = regs.cr3;
		sample.gva   = gva;
		if ( h )
			(void)h->queryDeferredVerifyFamily( req.altp2m_idx, req.u.mem_access.gfn,
			                                    static_cast<uint32_t>( req.u.mem_access.flags ), familyHint );

		eptOpt_->onMemAccess( req.altp2m_idx, req.u.mem_access.gfn, read, write, execute,
		                      static_cast<uint32_t>( req.u.mem_access.flags ), familyHint, sample );
	}

	switch ( action ) {
		case EMULATE_NOWRITE:
		case SKIP_INSTRUCTION:
			if ( xc_.version != Version( 4, 6 ) || xc_.isXenServer ) {
				skip                  = true;
				rsp.data.regs.x86.rip = req.data.regs.x86.rip + instructionSize;
				rsp.flags |= VM_EVENT_FLAG_SET_REGISTERS;
				rsp.flags &= ~VM_EVENT_FLAG_EMULATE;
			} else
				rsp.flags |= VM_EVENT_FLAG_EMULATE_NOWRITE;
			break;

		case ALLOW_VIRTUAL:
			// go on, but don't emulate (monitoring application changed EIP)
			rsp.flags &= ~VM_EVENT_FLAG_EMULATE;
			break;

		case EMULATE_SET_CTXT:
			memcpy( rsp.data.emul.read.data, emulatorCtx.data_,
			        std::min( ( std::size_t )emulatorCtx.size_, sizeof( rsp.data.emul.read.data ) ) );
			rsp.data.emul.read.size = emulatorCtx.size_;
			rsp.flags |= VM_EVENT_FLAG_SET_EMUL_READ_DATA;
			break;

		case NONE:
		default:
			/*
			if ( useAltP2m_ && // ( execute || gptFault ) &&
			     req.flags & VM_EVENT_FLAG_ALTERNATE_P2M ) {
			        rsp.flags = req.flags |
			                    VM_EVENT_FLAG_TOGGLE_SINGLESTEP;
			        rsp.flags &= ~VM_EVENT_FLAG_EMULATE;
			        rsp.altp2m_idx = 0;
			        singlestepP2mIdx[req.vcpu_id] = req.altp2m_idx;
			}
			*/
			break;
	}
}

template <typename Request, typename Response> void XenEventManager::handleCrWrite( const Request &req, Response &rsp )
{
	Registers      regs;
	unsigned short crNumber = 3;
	EventHandler * h        = handler();

	StatsCounter counter( "eventsWriteCtrlReg" );
	if ( eptOpt_ )
		eptOpt_->onCrWrite();

	rsp.u.write_ctrlreg.index = req.u.write_ctrlreg.index;

	if ( !h )
		return;

	if ( req.u.write_ctrlreg.index == VM_EVENT_X86_XCR0 ) {
		h->handleXSETBV( req.vcpu_id );
		return;
	}

	switch ( req.u.write_ctrlreg.index ) {
		case VM_EVENT_X86_CR0:
			crNumber = 0;
			break;
		case VM_EVENT_X86_CR4:
			crNumber = 4;
			break;
		case VM_EVENT_X86_CR3:
		default:
			crNumber = 3;
			break;
	}

	if ( !copyRegistersWithFallback( req, driver_, regs, "write-ctrlreg" ) )
		return;

	HVAction action = NONE;

	h->handleCR( req.vcpu_id, crNumber, regs, req.u.write_ctrlreg.old_value, req.u.write_ctrlreg.new_value,
	             action );

	if ( action == SKIP_INSTRUCTION || action == EMULATE_NOWRITE )
		rsp.flags |= VM_EVENT_FLAG_DENY;
}

template <typename Request, typename Response> void XenEventManager::handleMsrWrite( const Request &req, Response &rsp )
{
	EventHandler *h = handler();

	StatsCounter counter( "eventsMovToMsr" );

	if ( !h )
		return;

	HVAction action = NONE;

	uint64_t oldValue;
	if ( req.version > 0x00000002 )
		oldValue = req.u.mov_to_msr.old_value;
	else {
		auto i = msrOldValueCache_.find( req.vcpu_id );
		if ( i == msrOldValueCache_.end() ) // not found
			oldValue = getMsr( req.vcpu_id, req.u.mov_to_msr.msr );
		else {
			auto j = i->second.find( req.u.mov_to_msr.msr );

			if ( j == i->second.end() ) // not found
				oldValue = getMsr( req.vcpu_id, req.u.mov_to_msr.msr );
			else
				oldValue = j->second;
		}
	}

	h->handleMSR( req.vcpu_id, req.u.mov_to_msr.msr, oldValue, req.u.mov_to_msr.new_value, action );

	if ( action == SKIP_INSTRUCTION || action == EMULATE_NOWRITE )
		rsp.flags |= VM_EVENT_FLAG_DENY;
	else if ( req.version <= 0x00000002 )
		msrOldValueCache_[req.vcpu_id][req.u.mov_to_msr.msr] = req.u.mov_to_msr.new_value;
}

template <typename Request, typename Response>
void XenEventManager::handleDescriptorWrite( const Request &req, Response &rsp, bool &skip )
{
	EventHandler *h = handler();

	StatsCounter counter( "eventsDtr" );

	if ( !h )
		return;

	HVAction  action = NONE;
	Registers regs;
	if ( !copyRegistersWithFallback( req, driver_, regs, "descriptor-access" ) )
		return;

	unsigned int flags = 0;

	switch ( req.u.desc_access.descriptor ) {
		case VM_EVENT_DESC_IDTR:
			flags |= BDVMI_DESC_ACCESS_IDTR;
			break;
		case VM_EVENT_DESC_GDTR:
			flags |= BDVMI_DESC_ACCESS_GDTR;
			break;
		case VM_EVENT_DESC_LDTR:
			flags |= BDVMI_DESC_ACCESS_LDTR;
			break;
		case VM_EVENT_DESC_TR:
			flags |= BDVMI_DESC_ACCESS_TR;
			break;
	}

	flags |= ( req.u.desc_access.is_write ? BDVMI_DESC_ACCESS_WRITE : BDVMI_DESC_ACCESS_READ );

	unsigned short instructionSize = 0;

	h->handleDescriptorAccess( req.vcpu_id, regs, flags, instructionSize, action );

	if ( action == SKIP_INSTRUCTION || action == EMULATE_NOWRITE ) {
		if ( xc_.version != Version( 4, 6 ) || xc_.isXenServer ) {
			skip                  = true;
			rsp.data.regs.x86.rip = req.data.regs.x86.rip + instructionSize;
			rsp.flags |= VM_EVENT_FLAG_SET_REGISTERS;
		} else
			logger << ERROR << "No instruction skip support!" << std::flush;
	} else if ( action != ALLOW_VIRTUAL ) // Do _nothing_ on ALLOW_VIRTUAL
		rsp.flags |= VM_EVENT_FLAG_EMULATE;
}

template <typename Request> void XenEventManager::handleBreakpoint( const Request &req )
{
	EventHandler *h        = handler();
	bool          reinject = ( h != nullptr );
	uint32_t      insn_len = ( req.version < 0x00000002 ? 1 : req.u.software_breakpoint.insn_length );
	uint8_t       type     = ( req.version < 0x00000002 ? HVMOP_TRAP_sw_exc : req.u.software_breakpoint.type );

	StatsCounter counter( "eventsBreakPoint" );

	if ( h ) {
		Registers regs;
		if ( !copyRegistersWithFallback( req, driver_, regs, "software-breakpoint" ) )
			return;

		reinject = !h->handleBreakpoint( req.vcpu_id, regs, gfn_to_gpa( req.u.software_breakpoint.gfn ) );
	}

	if ( reinject && xc_.hvmInjectTrap( domain_, req.vcpu_id, X86_TRAP_INT3, type, ~0u, insn_len, 0 ) < 0 )
		logger << ERROR << "Could not reinject breakpoint" << std::flush;
}

void XenEventManager::stop()
{
	if ( stop_ ) // It's already been called
		return;

	EventHandler *h = handler();

	if ( h )
		h->handleSessionOver( guestState_ );

	stop_ = true;

#ifndef DISABLE_MEM_EVENT
	disableXSETBVEvents();
	disableCrEvents( 0 );
	disableCrEvents( 3 );
	disableCrEvents( 4 );
#endif // DISABLE_MEM_EVENT
}

bool XenEventManager::requestEptOpen( uint16_t view, uint64_t gfn, uint32_t access, uint32_t windowMs,
                                      uint32_t reason, uint32_t family )
{
	if ( !eptOpt_ )
		return false;

	if ( !eptOpt_->requestOpenExplicit( view, gfn, access, windowMs, reason, family ) )
		return false;

	// Explicit OPEN requests may come outside the regular mem_access flow; flush immediately.
	driver_.flushPageProtections();
	return true;
}

bool XenEventManager::registerEptHookPage( uint16_t view, uint64_t gfn, uint32_t access, uint32_t family,
                                           uint32_t mode )
{
	if ( !eptOpt_ )
		return false;

	return eptOpt_->registerHookPage( view, gfn, access, family, mode );
}

bool XenEventManager::unregisterEptHookPage( uint16_t view, uint64_t gfn, uint32_t access, uint32_t family,
                                             uint32_t mode )
{
	if ( !eptOpt_ )
		return false;

	return eptOpt_->unregisterHookPage( view, gfn, access, family, mode );
}

void XenEventManager::initXenStore()
{
	watchToken_          = "/local/domain/0/device-model/" + std::to_string( domain_ );
	controlXenStorePath_ = "/local/domain/" + std::to_string( domain_ ) + "/vm-data/introspection-control";

	const std::string value = "started";

	if ( !xs_.write( XS::xbtNull, controlXenStorePath_, value.c_str(), value.length() ) )
		logger << ERROR << "Could not write XenStore key " << controlXenStorePath_ << std::flush;

	if ( !xs_.watch( "@releaseDomain", watchToken_ ) || !xs_.watch( watchToken_, watchToken_ ) ||
	     !xs_.watch( controlXenStorePath_, watchToken_ ) )
		throw std::runtime_error( "[Xen events] xs_watch() failed" );
}

#define INIT_EVENT_CHANNEL( VERSION )                                                                                  \
	{                                                                                                              \
		backRing_ = new vm_event_v##VERSION##_back_ring_t;                                                     \
		SHARED_RING_INIT( ( vm_event_v##VERSION##_sring_t * )ringPage_ );                                      \
		BACK_RING_INIT( ( vm_event_v##VERSION##_back_ring_t * )backRing_,                                      \
		                ( vm_event_v##VERSION##_sring_t * )ringPage_, XC::pageSize );                          \
	}

void XenEventManager::initEventChannels()
{
	/* Open event channel */
	xce_ = xc_.evtchnOpen();

	if ( !xce_ ) {
		cleanup();
		throw std::runtime_error( "[Xen events] failed to open event channel (modprobe xen_evtchn?)" );
	}

	evtchnOn_ = true;

	/* Bind event notification */
	port_ = xc_.evtchnBindInterdomain( xce_, domain_, evtchnPort_ );

	if ( port_ < 0 ) {
		cleanup();
		throw std::runtime_error( "[Xen events] failed to bind event channel" );
	}

	evtchnBindOn_ = true;

	vmEventInterfaceVersion_ = xc_.vmEventGetVersion();

	logger << DEBUG << "VM_EVENT_INTERFACE_VERSION: 0x" << std::hex << std::setfill( '0' ) << std::setw( 8 )
	       << vmEventInterfaceVersion_ << std::flush;

#define private rprivate
	switch ( vmEventInterfaceVersion_ ) {
		case 7:
			INIT_EVENT_CHANNEL( 7 );
			break;
		case 5:
			INIT_EVENT_CHANNEL( 5 );
			break;
		case 4:
			INIT_EVENT_CHANNEL( 4 );
			break;
		default:
			INIT_EVENT_CHANNEL( 3 );
			break;
	}
#undef private
}

void XenEventManager::initMemAccess()
{
	ringPage_ = xc_.monitorEnable( domain_, &evtchnPort_ );

	if ( ringPage_ == nullptr ) {
		cleanup();

		switch ( errno ) {
			case EBUSY:
				throw std::runtime_error(
				    "[Xen events] the domain is either already connected "
				    "with a monitoring application, or such an application crashed after "
				    "connecting to it" );
			case ENODEV:
				throw std::runtime_error( "[Xen events] EPT not supported for this guest" );
			default:
				throw std::runtime_error(
				    std::string( "[Xen events] error initialising shared page: " ) +
				    strerror( errno ) );
		}
	}

	memAccessOn_ = true;

	initEventChannels();

	xc_.domainSetAccessRequired( domain_, 0 );
}

int XenEventManager::waitForEventOrTimeout( int ms )
{
#ifndef DISABLE_MEM_EVENT
	struct pollfd fd[2];

	fd[0].fd     = xs_.fileno();
	fd[0].events = POLLIN | POLLERR;
	fd[1].fd     = xc_.evtchnFd( xce_ );
	fd[1].events = POLLIN | POLLERR;

	int rc = poll( fd, 2, ms );
#else
	struct pollfd fd[1];

	fd[0].fd     = xs_.fileno();
	fd[0].events = POLLIN | POLLERR;

	int rc = poll( fd, 1, ms );
#endif

	if ( rc == 0 ) { // poll() timeout
		return 0;
	}

	if ( rc < 0 ) {
		if ( errno == EINTR ) // interrupted by signal
			return 0;

		throw std::runtime_error( "[Xen events] poll() failed" );
	}

	if ( fd[0].revents & POLLIN ) { // a XenStore event
		std::vector<std::string> vec;

		if ( xs_.readWatch( vec ) && vec[XS::watchToken] == watchToken_ ) {
			/* Our domain is being shut down */
			if ( vec[XS::watchPath] == watchToken_ ) {
				if ( firstReleaseWatch_ ) {
					// Ignore first triggered watch, xs_watch() does that.
					firstReleaseWatch_ = false;
				} else {
					xs_transaction_t         th = xs_.transactionStart();
					std::vector<std::string> dir;

					if ( !xs_.directory( th, vec[XS::watchPath], dir ) ) {
						guestState_ = ( xs_.isDomainIntroduced( domain_ ) != 0 )
						    ? RUNNING
						    : SHUTDOWN_IN_PROGRESS;
						stop();
					}

					xs_.transactionEnd( th, 0 );
				}
			} else if ( vec[XS::watchPath] == controlXenStorePath_ ) {
				if ( firstControlCommand_ ) {
					// Ignore first triggered watch, xs_watch() does that.
					firstControlCommand_ = false;
				} else {
					CUniquePtr<char> value(
					    xs_.readTimeout( XS::xbtNull, vec[XS::watchPath], nullptr, 1 ) );

					if ( value ) {
						std::string tmp = value.get();

						logger << INFO << "Received control command: " << tmp << std::flush;

						if ( tmp == "shutdown" ) {
							guestState_ = RUNNING;
							stop();
						}
					}
				}
			} else if ( vec[XS::watchPath] == "@releaseDomain" ) {
				if ( !xs_.isDomainIntroduced( domain_ ) ) {
					guestState_ = POST_SHUTDOWN;
					stop();
				}
			}

			return 0;
		}
	}

#ifndef DISABLE_MEM_EVENT
	if ( fd[1].revents & POLLIN ) { // a vm_event
		int port = xc_.evtchnPending( xce_ );

		if ( port == -1 )
			throw std::runtime_error( "[Xen events] failed to read port from event channel" );

		if ( xc_.evtchnUnmask( xce_, port ) != 0 )
			throw std::runtime_error( "[Xen events] failed to unmask event channel port" );

		return port;
	}
#endif

	// shouldn't be here
	throw std::runtime_error( "[Xen events] error getting event" );
}

template <typename Request, typename Ring> void XenEventManager::getRequest( Request &req )
{
	Ring *      backRing   = static_cast<Ring *>( backRing_ );
	RING_IDX    reqCons    = backRing->req_cons;
	const void *ringReqPtr = RING_GET_REQUEST( backRing, reqCons );

	/* Copy request */
	memcpy( &req, ringReqPtr, sizeof( req ) );
	++reqCons;

	/* Update ring */
	backRing->req_cons         = reqCons;
	backRing->sring->req_event = reqCons + 1;
}

template <typename Response, typename Ring> void XenEventManager::putResponse( const Response &rsp )
{
	Ring *   backRing = static_cast<Ring *>( backRing_ );
	RING_IDX rspProd  = backRing->rsp_prod_pvt;

	/* Copy response */
	memcpy( RING_GET_RESPONSE( backRing, rspProd ), &rsp, sizeof( rsp ) );
	++rspProd;

	/* Update ring */
	backRing->rsp_prod_pvt = rspProd;
	RING_PUSH_RESPONSES( backRing );
}

void XenEventManager::resumePage()
{
	/* Tell Xen page is ready */
	if ( xc_.evtchnNotify( xce_, port_ ) < 0 )
		throw std::runtime_error( "[Xen events] error resuming page" );
}

std::string XenEventManager::uuid()
{
	return driver_.uuid();
}

uint64_t XenEventManager::getMsr( unsigned short vcpu, uint32_t msr ) const
{
	bdvmi::Registers regs;

	if ( !driver_.registers( vcpu, regs ) )
		return 0;

	switch ( msr ) {
		case MSR_IA32_SYSENTER_CS:
			return regs.sysenter_cs;
		case MSR_IA32_SYSENTER_ESP:
			return regs.sysenter_esp;
		case MSR_IA32_SYSENTER_EIP:
			return regs.sysenter_eip;
		case MSR_EFER:
			return regs.msr_efer;
		case MSR_LSTAR:
			return regs.msr_lstar;
		case MSR_FS_BASE:
			return regs.fs_base;
		case MSR_GS_BASE:
			return regs.gs_base;
		case MSR_STAR:
			return regs.msr_star;
		case MSR_IA32_CR_PAT:
			return regs.msr_pat;
		case MSR_SHADOW_GS_BASE:
			return regs.shadow_gs;
		case MSR_IA32_MISC_ENABLE:
		case MSR_IA32_MC0_CTL:
		default:
			return 0;
	}
}

} // namespace bdvmi
