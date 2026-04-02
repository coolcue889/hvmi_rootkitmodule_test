/*
 * Copyright (c) 2020 Bitdefender
 * SPDX-License-Identifier: Apache-2.0
 */
#include "introcoremanager.h"
#include <algorithm>
#include "hvmitooltask.h"
#include <bdvmi/eventmanager.h>
#include <bdvmi/logger.h>
#include <bdvmi/statscollector.h>
#include <regex>
#include <chrono>
#include <cctype>
#include <codecvt>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <experimental/filesystem>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <iomanip>
#include <locale>
#include <limits>
#include <mutex>
#include <poll.h>
#include <pthread.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>
#include "rootkitanalyzer.h"
#include "rootkitbehavior.h"


#ifdef FUZZ_INTROCORE
// Should fail roughly 50% of the time
bool g_startFailing = false;
#define START_FAILING_IF_FUZZING()                                                                                     \
	{                                                                                                              \
		g_startFailing = true;                                                                                 \
	}
#define FAIL_IF_FUZZING()                                                                                              \
	{                                                                                                              \
		if ( g_startFailing && ( rand() % 2 ) )                                                                \
			return INT_STATUS_UNSUCCESSFUL;                                                                \
	}
#else
#define START_FAILING_IF_FUZZING()
#define FAIL_IF_FUZZING()
#endif

extern sig_atomic_t g_stop;
extern sig_atomic_t g_introInit;
IntrocoreManager *  g_guestHandle; // For BugCheck(), IntTracePrint(), and close signal handler

namespace {

constexpr char UNKNOWN[] = "*";

#define DOMAIN_UUID ( g_guestHandle ? g_guestHandle->domainUuid_.c_str() : UNKNOWN )

#define WORKING_CPU( x ) ( x == IG_CURRENT_VCPU ? pim->currentCpu_ : x )

/* Taken from the Google Chromium project */
#define COUNT_OF( __x )                                                                                                \
	( ( sizeof( __x ) / sizeof( 0 [__x] ) ) / ( ( size_t )( !( sizeof( __x ) % sizeof( 0 [__x] ) ) ) ) )

using cfreeFunc = void ( * )( void * );

std::string utf16ToUtf8( const WCHAR *s )
{
	static std::mutex                                                        mtx;
	static std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> conversion;
	std::string                                                              ret;

	try {
		std::lock_guard<std::mutex> lock( mtx );
		ret = conversion.to_bytes( reinterpret_cast<const char16_t *>( s ) );
	} catch ( ... ) {
	}

	return ret;
}

std::u16string utf8ToUtf16( const char *s )
{
	static std::mutex                                                        mtx;
	static std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> conversion;
	std::u16string                                                           ret;

	try {
		std::lock_guard<std::mutex> lock( mtx );
		ret = conversion.from_bytes( s );
	} catch ( ... ) {
	}

	return ret;
}

static uint64_t monotonicMsNow()
{
	return static_cast<uint64_t>(
	    std::chrono::duration_cast<std::chrono::milliseconds>(
	        std::chrono::steady_clock::now().time_since_epoch() )
	        .count() );
}

static bool parseBoolWord( const std::string &word, bool &value )
{
	std::string v = word;
	std::transform( v.begin(), v.end(), v.begin(), []( unsigned char c ) { return static_cast<char>( std::tolower( c ) ); } );

	if ( v == "1" || v == "true" || v == "on" || v == "yes" ) {
		value = true;
		return true;
	}

	if ( v == "0" || v == "false" || v == "off" || v == "no" ) {
		value = false;
		return true;
	}

	return false;
}

static bool parseU32Word( const std::string &word, uint32_t &value )
{
	if ( word.empty() )
		return false;

	char *end = nullptr;
	const unsigned long parsed = std::strtoul( word.c_str(), &end, 10 );
	if ( end == word.c_str() || *end != '\0' )
		return false;

	if ( parsed > std::numeric_limits<uint32_t>::max() )
		return false;

	value = static_cast<uint32_t>( parsed );
	return true;
}

static bool isSafeDebuggerToken( const std::string &token )
{
	if ( token.empty() )
		return false;

	for ( const unsigned char c : token ) {
		if ( std::isalnum( c ) || c == '_' || c == '-' || c == '.' || c == ':' )
			continue;
		return false;
	}

	return true;
}

static void setEnvBoolWord( const char *name, bool value )
{
	setenv( name, value ? "1" : "0", 1 );
}

static void setEnvU32Word( const char *name, uint32_t value )
{
	char buf[32];
	snprintf( buf, sizeof( buf ), "%u", value );
	setenv( name, buf, 1 );
}

static void applyEptOptRuntimeEnv( const HvmiSettings::EptOptConfig &cfg )
{
	setEnvBoolWord( "BDVMI_EPT_OPT_TELEMETRY", cfg.telemetry );
	setEnvBoolWord( "BDVMI_EPT_OPT_ENABLE", cfg.enable );
	setEnvBoolWord( "BDVMI_EPT_OPT_DUMP", cfg.dump );

	setEnvU32Word( "BDVMI_EPT_OPT_WINDOW_MS", cfg.openWindowMs );
	setEnvU32Word( "BDVMI_EPT_OPT_COOLDOWN_MS", cfg.cooldownMs );

	setEnvU32Word( "BDVMI_EPT_OPT_HOT_GFN_THRESHOLD", cfg.hotGfnThreshold );
	setEnvU32Word( "BDVMI_EPT_OPT_HOT_GFN_EMERGENCY", cfg.hotGfnEmergency );

	setEnvU32Word( "BDVMI_EPT_OPT_BUDGET_MS_PER_TICK", cfg.budgetMsPerTick );
	setEnvU32Word( "BDVMI_EPT_OPT_MAX_ITEMS_PER_TICK", cfg.maxItemsPerTick );

	setEnvU32Word( "BDVMI_EPT_OPT_TOPK", cfg.topK );
	setEnvU32Word( "BDVMI_EPT_OPT_MAX_PAGES", cfg.maxPages );
	setEnvU32Word( "BDVMI_EPT_OPT_WINDOW_SLIDING_MS", cfg.slidingWindowMs );
	setEnvU32Word( "BDVMI_EPT_OPT_HOT_EXEC_WINDOW_MS", cfg.hotExecWindowMs );
	setEnvU32Word( "BDVMI_EPT_OPT_HOT_WRITE_WINDOW_MS", cfg.hotWriteWindowMs );
	setEnvU32Word( "BDVMI_EPT_OPT_HOT_READ_WINDOW_MS", cfg.hotReadWindowMs );

	setEnvBoolWord( "BDVMI_EPT_OPT_AUTO_OPEN_EXEC", cfg.autoOpenExec );
	setEnvBoolWord( "BDVMI_EPT_OPT_AUTO_OPEN_WRITE", cfg.autoOpenWrite );
	setEnvBoolWord( "BDVMI_EPT_OPT_AUTO_OPEN_READ", cfg.autoOpenRead );
}

constexpr uint32_t kEptOptReasonAccessMask  = 0x7U;
constexpr uint32_t kEptOptReasonFamilyShift = 16U;
constexpr uint32_t kEptOptReasonFamilyMask  = 0xFFU << kEptOptReasonFamilyShift;
constexpr uint32_t kEptOptReasonSourceShift = 24U;
constexpr uint32_t kEptOptReasonSourceMask  = 0xFFU << kEptOptReasonSourceShift;
constexpr uint16_t kEptOptAnyView           = 0xFFFFU;
thread_local uint16_t gCurrentEptViolationViewTls = kEptOptAnyView;

static uint16_t currentEptViolationViewTls()
{
	return gCurrentEptViolationViewTls;
}

enum EptOptReasonSource : uint32_t {
	eptOptReasonSourceUnknown  = 0,
	eptOptReasonSourceHotExec  = 1,
	eptOptReasonSourceHotWrite = 2,
	eptOptReasonSourceHotRead  = 3,
};

// Family classes used by deferred-verify routing.
enum EptOptFamilyClass : uint32_t {
	eptOptFamilyUnknown             = 0,
	eptOptFamilyInlineExec          = 1,
	eptOptFamilyStaticWriteAnchors  = 2,
	eptOptFamilyGenericWrite        = 3,
	eptOptFamilyGenericRead         = 4,
	eptOptFamilyInternalGuard       = 5,
	eptOptFamilyProcessExecMonitor  = 6,
	eptOptFamilyRuntimeWriteAnchors = 7,
};

enum class DeferredVerifyMode : uint8_t {
	Off,
	Deferred,
	Force,
};

enum class HookLifecycleMode : uint8_t {
	Strict,
	OneShot,
	DeferredVerify,
	PeriodicOnly,
};

static uint32_t deferredVerifyReasonSource( uint32_t reason )
{
	return ( reason & kEptOptReasonSourceMask ) >> kEptOptReasonSourceShift;
}

static uint32_t deferredVerifyReasonFamily( uint32_t reason )
{
	return ( reason & kEptOptReasonFamilyMask ) >> kEptOptReasonFamilyShift;
}

static bool isRuntimeWriteAnchorName( const std::string &anchorName )
{
	static const char *const kRuntimeWriteAnchors[] = {
		"lsm_hook_heads_hash",
		"nf_hooks_needed_hash",
		"init_cred_hash",
		"proc_modules_fops_hash",
		"proc_root_fops_hash",
		"ext4_dir_fops_hash",
		"proc_net_tcp4_seq_ops_hash",
		"proc_net_tcp6_seq_ops_hash",
		"proc_net_udp_seq_ops_hash",
		"proc_net_udp6_seq_ops_hash",
	};

	for ( const char *candidate : kRuntimeWriteAnchors ) {
		if ( anchorName == candidate )
			return true;
	}

	return false;
}

static uint32_t classifyEptViolationFamily( const EVENT_EPT_VIOLATION &info )
{
	if ( ( info.Violation & IG_EPT_HOOK_EXECUTE ) != 0 ) {
		if ( info.Victim.Type == introObjectTypeInternal || info.Victim.Type == introObjectTypeRaw )
			return eptOptFamilyInternalGuard;
		if ( info.Victim.Type == introObjectTypeProcess )
			return eptOptFamilyProcessExecMonitor;
		return eptOptFamilyInlineExec;
	}

	if ( ( info.Violation & IG_EPT_HOOK_WRITE ) != 0 ) {
		switch ( info.Victim.Type ) {
			case introObjectTypeInternal:
			case introObjectTypeRaw:
				return eptOptFamilyInternalGuard;
			case introObjectTypeSsdt:
			case introObjectTypeFastIoDispatch:
			case introObjectTypeDriverObject:
			case introObjectTypeKmModule:
			case introObjectTypeIdt:
			case introObjectTypeGdt:
			case introObjectTypeIdtr:
			case introObjectTypeGdtr:
			case introObjectTypeKmLoggerContext:
				return eptOptFamilyStaticWriteAnchors;
			default:
				return eptOptFamilyGenericWrite;
		}
	}

	if ( ( info.Violation & IG_EPT_HOOK_READ ) != 0 )
		return eptOptFamilyGenericRead;

	return eptOptFamilyUnknown;
}

static uint32_t classifyRootkitViolationFamily( const EVENT_ROOTKIT_VIOLATION &info )
{
	const std::string ruleName = info.RuleName;
	if ( isRuntimeWriteAnchorName( ruleName ) )
		return eptOptFamilyRuntimeWriteAnchors;

	if ( info.EventType == rkEventAnchorTamper )
		return eptOptFamilyStaticWriteAnchors;

	const std::string ruleId = info.RuleId;
	if ( !ruleId.empty() && ruleId.find( "RK-INLINE-HOOK" ) == 0 )
		return eptOptFamilyInlineExec;

	if ( ( info.Evidence.ValidFlags & rkEvidenceValidBehavior ) != 0 &&
	     info.Evidence.Behavior.Operation == rkBehaviorInlineHookExec )
		return eptOptFamilyInlineExec;

	if ( ( info.Evidence.ValidFlags & rkEvidenceValidAnchor ) != 0 )
		return eptOptFamilyStaticWriteAnchors;

	return eptOptFamilyUnknown;
}

static const char *deferredVerifyReasonSourceToString( uint32_t source )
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

static bool parseDeferredVerifyModeWord( const std::string &word, DeferredVerifyMode &mode )
{
	std::string v = word;
	std::transform( v.begin(), v.end(), v.begin(), []( unsigned char c ) { return static_cast<char>( std::tolower( c ) ); } );

	if ( v == "off" || v == "disabled" || v == "disable" || v == "none" ) {
		mode = DeferredVerifyMode::Off;
		return true;
	}
	if ( v == "deferred" || v == "deferred_verify" || v == "deferred-verify" || v == "dv" || v.empty() ) {
		mode = DeferredVerifyMode::Deferred;
		return true;
	}
	if ( v == "force" || v == "strict" || v == "immediate" || v == "one_shot" || v == "oneshot" ||
	     v == "one-shot" ) {
		mode = DeferredVerifyMode::Force;
		return true;
	}
	if ( v == "periodic_only" || v == "periodiconly" || v == "periodic-only" || v == "periodic" ) {
		mode = DeferredVerifyMode::Off;
		return true;
	}

	return false;
}

static const char *deferredVerifyModeToString( DeferredVerifyMode mode )
{
	switch ( mode ) {
		case DeferredVerifyMode::Off:
			return "off";
		case DeferredVerifyMode::Force:
			return "force";
		case DeferredVerifyMode::Deferred:
		default:
			return "deferred";
	}
}

static bool parseHookLifecycleModeWord( const std::string &word, HookLifecycleMode &mode )
{
	std::string v = word;
	std::transform( v.begin(), v.end(), v.begin(), []( unsigned char c ) { return static_cast<char>( std::tolower( c ) ); } );

	if ( v == "strict" || v == "force" || v == "immediate" ) {
		mode = HookLifecycleMode::Strict;
		return true;
	}
	if ( v == "one_shot" || v == "oneshot" || v == "one-shot" ) {
		mode = HookLifecycleMode::OneShot;
		return true;
	}
	if ( v == "deferred_verify" || v == "deferred-verify" || v == "deferred" || v == "dv" || v.empty() ) {
		mode = HookLifecycleMode::DeferredVerify;
		return true;
	}
	if ( v == "periodic_only" || v == "periodiconly" || v == "periodic-only" || v == "periodic" ||
	     v == "off" || v == "disabled" || v == "disable" || v == "none" ) {
		mode = HookLifecycleMode::PeriodicOnly;
		return true;
	}

	return false;
}

static const char *hookLifecycleModeToString( HookLifecycleMode mode )
{
	switch ( mode ) {
		case HookLifecycleMode::Strict:
			return "strict";
		case HookLifecycleMode::OneShot:
			return "one_shot";
		case HookLifecycleMode::PeriodicOnly:
			return "periodic_only";
		case HookLifecycleMode::DeferredVerify:
		default:
			return "deferred_verify";
	}
}

static uint32_t hookLifecycleModeToWireValue( HookLifecycleMode mode )
{
	switch ( mode ) {
		case HookLifecycleMode::Strict:
			return 0U;
		case HookLifecycleMode::OneShot:
			// One-shot must behave as strict from the EPT-open perspective: first violation is required.
			return 0U;
		case HookLifecycleMode::DeferredVerify:
			return 2U;
		case HookLifecycleMode::PeriodicOnly:
			return 3U;
		default:
			return 2U;
	}
}

static uint32_t hookLifecycleWireModePriority( uint32_t wireMode )
{
	switch ( wireMode ) {
		case 0U:
			return 0U;
		case 2U:
			return 1U;
		case 3U:
			return 2U;
		default:
			return 3U;
	}
}

struct DeferredVerifyModeSelection {
	DeferredVerifyMode mode{ DeferredVerifyMode::Deferred };
	bool               explicitSourceOverride{ false };
};

static DeferredVerifyModeSelection deferredVerifyModeFromConfig( const HvmiSettings::EptOptConfig &cfg,
                                                                 uint32_t sourceClass )
{
	std::string modeWord = cfg.deferredVerifyModeDefault;
	bool        explicitSourceOverride = false;

	switch ( sourceClass ) {
		case eptOptReasonSourceHotExec:
			if ( !cfg.deferredVerifyModeHotExec.empty() ) {
				modeWord = cfg.deferredVerifyModeHotExec;
				explicitSourceOverride = true;
			}
			break;
		case eptOptReasonSourceHotWrite:
			if ( !cfg.deferredVerifyModeHotWrite.empty() ) {
				modeWord = cfg.deferredVerifyModeHotWrite;
				explicitSourceOverride = true;
			}
			break;
		case eptOptReasonSourceHotRead:
			if ( !cfg.deferredVerifyModeHotRead.empty() ) {
				modeWord = cfg.deferredVerifyModeHotRead;
				explicitSourceOverride = true;
			}
			break;
		case eptOptReasonSourceUnknown:
			if ( !cfg.deferredVerifyModeUnknown.empty() ) {
				modeWord = cfg.deferredVerifyModeUnknown;
				explicitSourceOverride = true;
			}
			break;
		default:
			break;
	}

	DeferredVerifyMode mode = DeferredVerifyMode::Deferred;
	if ( parseDeferredVerifyModeWord( modeWord, mode ) )
		return DeferredVerifyModeSelection{ mode, explicitSourceOverride };

	return DeferredVerifyModeSelection{ DeferredVerifyMode::Deferred, explicitSourceOverride };
}

static std::string selectSourceScopedCommand( uint32_t sourceClass, const std::string &unknownCmd,
                                              const std::string &hotReadCmd, const std::string &hotWriteCmd,
                                              const std::string &hotExecCmd, const std::string &fallbackCmd )
{
	switch ( sourceClass ) {
		case eptOptReasonSourceHotExec:
			if ( !hotExecCmd.empty() )
				return hotExecCmd;
			break;
		case eptOptReasonSourceHotWrite:
			if ( !hotWriteCmd.empty() )
				return hotWriteCmd;
			break;
		case eptOptReasonSourceHotRead:
			if ( !hotReadCmd.empty() )
				return hotReadCmd;
			break;
		case eptOptReasonSourceUnknown:
			if ( !unknownCmd.empty() )
				return unknownCmd;
			break;
		default:
			break;
	}

	return fallbackCmd;
}

static const HvmiSettings::EptOptConfig::DeferredVerifyFamilyPolicy *
findDeferredVerifyFamilyPolicy( const HvmiSettings::EptOptConfig &cfg, uint32_t familyClass )
{
	for ( const auto &policy : cfg.deferredVerifyFamilies ) {
		if ( policy.id == familyClass )
			return &policy;
	}

	return nullptr;
}

static HvmiSettings::EptOptConfig::DeferredVerifyFamilyPolicy *
findDeferredVerifyFamilyPolicyMutable( HvmiSettings::EptOptConfig &cfg, uint32_t familyClass )
{
	for ( auto &policy : cfg.deferredVerifyFamilies ) {
		if ( policy.id == familyClass )
			return &policy;
	}

	return nullptr;
}

static HvmiSettings::EptOptConfig::DeferredVerifyFamilyPolicy &
ensureDeferredVerifyFamilyPolicy( HvmiSettings::EptOptConfig &cfg, uint32_t familyClass )
{
	auto *existing = findDeferredVerifyFamilyPolicyMutable( cfg, familyClass );
	if ( existing )
		return *existing;

	HvmiSettings::EptOptConfig::DeferredVerifyFamilyPolicy p{};
	p.id = familyClass;
	cfg.deferredVerifyFamilies.push_back( p );
	return cfg.deferredVerifyFamilies.back();
}

static void compactDeferredVerifyFamilyPolicies( HvmiSettings::EptOptConfig &cfg )
{
	auto &families = cfg.deferredVerifyFamilies;
	families.erase( std::remove_if( families.begin(), families.end(),
	                                []( const auto &policy ) {
		                                return policy.mode.empty() && policy.command.empty() &&
		                                       policy.crossViewCommand.empty() &&
		                                       policy.lifecycleCommand.empty();
	                                } ),
	                families.end() );
}

static HookLifecycleMode defaultHookLifecycleModeForFamily( uint32_t familyClass )
{
	switch ( familyClass ) {
		case eptOptFamilyInlineExec:
		case eptOptFamilyRuntimeWriteAnchors:
			return HookLifecycleMode::DeferredVerify;
		case eptOptFamilyStaticWriteAnchors:
		case eptOptFamilyInternalGuard:
		case eptOptFamilyProcessExecMonitor:
			return HookLifecycleMode::Strict;
		case eptOptFamilyGenericWrite:
		case eptOptFamilyGenericRead:
		case eptOptFamilyUnknown:
		default:
			return HookLifecycleMode::DeferredVerify;
	}
}

static HookLifecycleMode resolveHookLifecycleModeForFamily(
    const HvmiSettings::EptOptConfig &cfg,
    const std::unordered_map<uint32_t, std::string> &modeOverrides,
    uint32_t familyClass )
{
	HookLifecycleMode mode = defaultHookLifecycleModeForFamily( familyClass );

	const auto *cfgFamilyPolicy = findDeferredVerifyFamilyPolicy( cfg, familyClass );
	if ( cfgFamilyPolicy && !cfgFamilyPolicy->mode.empty() ) {
		HookLifecycleMode parsed = HookLifecycleMode::DeferredVerify;
		if ( parseHookLifecycleModeWord( cfgFamilyPolicy->mode, parsed ) )
			mode = parsed;
	}

	const auto itOverride = modeOverrides.find( familyClass );
	if ( itOverride != modeOverrides.end() ) {
		HookLifecycleMode parsed = HookLifecycleMode::DeferredVerify;
		if ( parseHookLifecycleModeWord( itOverride->second, parsed ) )
			mode = parsed;
	}

	return mode;
}

struct HookLifecycleCommands {
	std::string enable{};
	std::string disable{};
	std::string disableAnchor{};
};

static std::string trimCopy( const std::string &word )
{
	constexpr char kIgnored[] = "\n\r\t ";
	const size_t first = word.find_first_not_of( kIgnored );
	if ( first == std::string::npos )
		return std::string{};

	const size_t last = word.find_last_not_of( kIgnored );
	return word.substr( first, last - first + 1U );
}

static bool splitCommandPair( const std::string &spec, const std::string &sep, std::string &lhs, std::string &rhs )
{
	const size_t pos = spec.find( sep );
	if ( pos == std::string::npos )
		return false;

	lhs = trimCopy( spec.substr( 0, pos ) );
	rhs = trimCopy( spec.substr( pos + sep.size() ) );
	return !lhs.empty() && !rhs.empty();
}

static bool endsWith( const std::string &value, const std::string &suffix )
{
	return value.size() >= suffix.size() &&
	       value.compare( value.size() - suffix.size(), suffix.size(), suffix ) == 0;
}

static bool replaceAllInPlace( std::string &value, const std::string &token, const std::string &with )
{
	if ( token.empty() )
		return false;

	bool changed = false;
	size_t pos = 0;
	while ( ( pos = value.find( token, pos ) ) != std::string::npos ) {
		value.replace( pos, token.size(), with );
		pos += with.size();
		changed = true;
	}

	return changed;
}

static bool parseHookLifecycleCommandSpec( const std::string &specWord, HookLifecycleCommands &commands )
{
	commands = HookLifecycleCommands{};
	const std::string spec = trimCopy( specWord );
	if ( spec.empty() || spec == "-" )
		return false;

	std::string lhs;
	std::string rhs;
	if ( splitCommandPair( spec, "=>", lhs, rhs ) || splitCommandPair( spec, "|", lhs, rhs ) ) {
		commands.enable = lhs;
		commands.disable = rhs;
		return true;
	}

	if ( spec.rfind( "enable:", 0 ) == 0 ) {
		commands.enable = trimCopy( spec.substr( sizeof( "enable:" ) - 1U ) );
		return !commands.enable.empty();
	}
	if ( spec.rfind( "disable:", 0 ) == 0 ) {
		commands.disable = trimCopy( spec.substr( sizeof( "disable:" ) - 1U ) );
		return !commands.disable.empty();
	}

	if ( spec.find( "{state}" ) != std::string::npos ||
	     spec.find( "%STATE%" ) != std::string::npos ||
	     spec.find( "%state%" ) != std::string::npos )
	{
		commands.enable = spec;
		commands.disable = spec;
		(void)replaceAllInPlace( commands.enable, "{state}", "enable" );
		(void)replaceAllInPlace( commands.enable, "%STATE%", "enable" );
		(void)replaceAllInPlace( commands.enable, "%state%", "enable" );
		(void)replaceAllInPlace( commands.disable, "{state}", "disable" );
		(void)replaceAllInPlace( commands.disable, "%STATE%", "disable" );
		(void)replaceAllInPlace( commands.disable, "%state%", "disable" );
		return !commands.enable.empty() && !commands.disable.empty();
	}

	if ( endsWith( spec, "_enable" ) ) {
		commands.enable = spec;
		commands.disable = spec;
		const size_t pos = commands.disable.rfind( "_enable" );
		commands.disable.replace( pos, sizeof( "_enable" ) - 1U, "_disable" );
		return true;
	}
	if ( endsWith( spec, "_disable" ) ) {
		commands.enable = spec;
		commands.disable = spec;
		const size_t pos = commands.enable.rfind( "_disable" );
		commands.enable.replace( pos, sizeof( "_disable" ) - 1U, "_enable" );
		return true;
	}

	return false;
}

static HookLifecycleCommands defaultHookLifecycleCommandsForFamily( uint32_t familyClass )
{
	HookLifecycleCommands commands;

	switch ( familyClass ) {
		case eptOptFamilyInlineExec:
			commands.enable = "!rk_inline_exec_enable";
			commands.disable = "!rk_inline_exec_disable";
			break;
		case eptOptFamilyStaticWriteAnchors:
		case eptOptFamilyRuntimeWriteAnchors:
			commands.enable = "!rk_bl_enable";
			commands.disable = "!rk_bl_disable";
			commands.disableAnchor = "!rk_bl_anchor_monitor_disable {anchor}";
			break;
		default:
			break;
	}

	return commands;
}

static HookLifecycleCommands resolveHookLifecycleCommandsForFamily(
    const HvmiSettings::EptOptConfig &cfg,
    const std::unordered_map<uint32_t, std::string> &lifecycleCommandOverrides,
    uint32_t familyClass )
{
	HookLifecycleCommands commands = defaultHookLifecycleCommandsForFamily( familyClass );

	std::string customSpec;
	const auto *cfgFamilyPolicy = findDeferredVerifyFamilyPolicy( cfg, familyClass );
	if ( cfgFamilyPolicy && !cfgFamilyPolicy->lifecycleCommand.empty() )
		customSpec = cfgFamilyPolicy->lifecycleCommand;

	const auto itOverride = lifecycleCommandOverrides.find( familyClass );
	if ( itOverride != lifecycleCommandOverrides.end() )
		customSpec = itOverride->second;

	if ( !customSpec.empty() ) {
		HookLifecycleCommands customCommands;
		if ( parseHookLifecycleCommandSpec( customSpec, customCommands ) ) {
			if ( !customCommands.enable.empty() )
				commands.enable = customCommands.enable;
			if ( !customCommands.disable.empty() )
				commands.disable = customCommands.disable;
			if ( !customCommands.disableAnchor.empty() )
				commands.disableAnchor = customCommands.disableAnchor;
		}
	}

	return commands;
}

static std::string materializeLifecycleCommand( const std::string &commandTemplate, const std::string &anchorName )
{
	if ( commandTemplate.empty() )
		return std::string{};

	std::string command = commandTemplate;

	const bool needsAnchor =
	    command.find( "{anchor}" ) != std::string::npos ||
	    command.find( "%ANCHOR%" ) != std::string::npos ||
	    command.find( "%anchor%" ) != std::string::npos;

	if ( !needsAnchor )
		return command;

	if ( !isSafeDebuggerToken( anchorName ) )
		return std::string{};

	(void)replaceAllInPlace( command, "{anchor}", anchorName );
	(void)replaceAllInPlace( command, "%ANCHOR%", anchorName );
	(void)replaceAllInPlace( command, "%anchor%", anchorName );
	return command;
}

static bool commandTemplateUsesAnchor( const std::string &commandTemplate )
{
	return commandTemplate.find( "{anchor}" ) != std::string::npos ||
	       commandTemplate.find( "%ANCHOR%" ) != std::string::npos ||
	       commandTemplate.find( "%anchor%" ) != std::string::npos;
}

static uint64_t deferredVerifyPageKey( uint16_t view, uint64_t gfn, uint32_t reason )
{
	const uint64_t accessClass = static_cast<uint64_t>( reason & kEptOptReasonAccessMask );
	const uint64_t familyClass = static_cast<uint64_t>( deferredVerifyReasonFamily( reason ) );
	const uint64_t sourceClass = static_cast<uint64_t>( deferredVerifyReasonSource( reason ) );

	// 64-bit mix to keep per-page/access/source throttling keys stable with low collision risk.
	uint64_t h = std::hash<uint64_t>{}( gfn );
	h ^= std::hash<uint16_t>{}( view ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
	h ^= std::hash<uint64_t>{}( accessClass ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
	h ^= std::hash<uint64_t>{}( familyClass ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
	h ^= std::hash<uint64_t>{}( sourceClass ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
	return h;
}

static uint64_t deferredVerifyFamilyHintKey( uint16_t view, uint64_t gfn, uint32_t accessClass )
{
	const uint64_t accessBits = static_cast<uint64_t>( accessClass & kEptOptReasonAccessMask );
	uint64_t       h = std::hash<uint64_t>{}( gfn );
	h ^= std::hash<uint16_t>{}( view ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
	h ^= std::hash<uint64_t>{}( accessBits ) + 0x9e3779b97f4a7c15ULL + ( h << 6 ) + ( h >> 2 );
	return h;
}

	static void trim( std::string &str )
	{
		constexpr char ignored[] = "\n\r\t ";

		str.erase( 0, str.find_first_not_of( ignored ) );
		str.erase( str.find_last_not_of( ignored ) + 1 );
	}

	// Map ROOTKIT_EVENT_TYPE to a concise string used in daemon logs.
	static const char *rootkitEventTypeToString( ROOTKIT_EVENT_TYPE type )
	{
	switch ( type ) {
		case rkEventHiddenProcess:
			return "hidden_process";
		case rkEventHiddenModule:
			return "hidden_module";
		case rkEventHiddenSocket:
			return "hidden_socket";
		case rkEventCredEscalation:
			return "cred_escalation";
		case rkEventCredSuspiciousShare:
			return "cred_suspicious_share";
		case rkEventAnchorTamper:
			return "anchor_tamper";
		case rkEventSuspiciousHook:
			return "suspicious_hook";
		case rkEventGhostCode:
			return "ghost_code";
		case rkEventOther:
		default:
			return "other";
	}
}

class ScopeTimer { // exception-safe

public:
	explicit ScopeTimer( const std::string &message )
	    : message_{ message }
	    , start_{ std::chrono::system_clock::now() }
	{
	}

	~ScopeTimer()
	{
		std::chrono::duration<double> elapsedSeconds = std::chrono::system_clock::now() - start_;

		bdvmi::logger << bdvmi::DEBUG << message_ << " timed at " << std::dec << elapsedSeconds.count()
		              << " seconds" << std::flush;
	}

private:
	std::string                                                 message_;
	std::chrono::time_point<std::chrono::high_resolution_clock> start_;
};

std::string computeEventUUID( const INTRO_PROCESS & /* process */ )
{
	// 当前实现中, 我们不为单个事件生成稳定的 UUID, 为避免在日志中给出
	// 具有误导性的全 0 值, 这里直接返回空字符串。
	return "";
}

std::string computeEventUUID( const INTRO_MODULE & /* module */ )
{
	return "";
}

std::string newUUID()
{
	return "";
}
//检查参数中的标志位，如果某个标志位被设置，则将字符串添加到ret中
std::string introOptionsToString( uint64_t options )
{
	std::string ret;

	if ( options & INTRO_OPT_PROT_KM_NT )
		ret += "km_nt ";

	if ( options & INTRO_OPT_PROT_KM_HAL )
		ret += "km_hal ";

	if ( options & INTRO_OPT_PROT_KM_HAL_HEAP_EXEC )
		ret += "km_hal_heap_exec ";

	if ( options & INTRO_OPT_PROT_KM_HAL_INT_CTRL )
		ret += "km_hal_int_ctrl ";

	if ( options & INTRO_OPT_PROT_KM_SSDT )
		ret += "km_ssdt ";

	if ( options & INTRO_OPT_PROT_KM_IDT )
		ret += "km_idt ";

	if ( options & INTRO_OPT_PROT_KM_HAL_DISP_TABLE )
		ret += "km_hdt ";

	if ( options & INTRO_OPT_PROT_KM_SYSTEM_CR3 )
		ret += "km_sys_cr3 ";

	if ( options & INTRO_OPT_PROT_KM_TOKEN_PTR )
		ret += "km_token ";

	if ( options & INTRO_OPT_PROT_KM_NT_DRIVERS )
		ret += "km_nt_drivers ";

	if ( options & INTRO_OPT_PROT_KM_AV_DRIVERS )
		ret += "km_av_drivers ";

	if ( options & INTRO_OPT_PROT_KM_XEN_DRIVERS )
		ret += "km_xen_drivers ";

	if ( options & INTRO_OPT_PROT_KM_DRVOBJ )
		ret += "km_drvobj ";

	if ( options & INTRO_OPT_PROT_KM_CR4 )
		ret += "km_cr4 ";

	if ( options & INTRO_OPT_PROT_KM_MSR_SYSCALL )
		ret += "km_msr_syscall ";

	if ( options & INTRO_OPT_PROT_KM_IDTR )
		ret += "km_idtr ";

	if ( options & INTRO_OPT_PROT_KM_SELF_MAP_ENTRY )
		ret += "km_self_map_entry ";

	if ( options & INTRO_OPT_PROT_KM_GDTR )
		ret += "km_gdtr ";

	if ( options & INTRO_OPT_PROT_KM_LOGGER_CONTEXT )
		ret += "kvm_logger_ctx ";

	if ( options & INTRO_OPT_PROT_KM_NT_EAT_READS )
		ret += "km_nt_eat_reads ";

	if ( options & INTRO_OPT_PROT_UM_MISC_PROCS )
		ret += "um_misc_procs ";

	if ( options & INTRO_OPT_PROT_UM_SYS_PROCS )
		ret += "um_sys_procs ";

	if ( options & INTRO_OPT_EVENT_PROCESSES )
		ret += "evt_process ";

	if ( options & INTRO_OPT_EVENT_MODULES )
		ret += "evt_module ";

	if ( options & INTRO_OPT_EVENT_OS_CRASH )
		ret += "evt_os_crash ";

	if ( options & INTRO_OPT_EVENT_PROCESS_CRASH )
		ret += "evt_process_crash ";

	if ( options & INTRO_OPT_AGENT_INJECTION )
		ret += "agent_injection ";

	if ( options & INTRO_OPT_FULL_PATH )
		ret += "full_path_protection ";

	if ( options & INTRO_OPT_KM_BETA_DETECTIONS )
		ret += "beta_detections ";

	if ( options & INTRO_OPT_BUGCHECK_CLEANUP )
		ret += "bugcheck_cleanup ";

	if ( options & INTRO_OPT_IN_GUEST_PT_FILTER )
		ret += "in_guest_pt_filter ";

	if ( options & INTRO_OPT_EVENT_CONNECTIONS )
		ret += "connection_events ";

	if ( options & INTRO_OPT_NOTIFY_ENGINES )
		ret += "notify_engines ";

	return ret;
}

std::string ipv4AddrToString( DWORD addr )
{
	return std::to_string( addr & 0xff ) + "." + std::to_string( ( addr >> 8 ) & 0xff ) + "." +
	    std::to_string( ( addr >> 16 ) & 0xff ) + "." + std::to_string( ( addr >> 24 ) & 0xff );
}

std::string ipv6AddrToString( const BYTE addr[16] )
{
	std::stringstream ss;

	ss << std::hex;

	for ( int i = 0; i < 16; ++i ) {
		ss << static_cast<int>( addr[i] );
		if ( i && i != 15 && ( i % 2 ) )
			ss << ":";
	}

	return ss.str();
}
//从连接事件中提取地址
void extractAddresses( const EVENT_CONNECTION_EVENT &connection, std::string &localAddress, std::string &remoteAddress )
{
	switch ( connection.Family ) {
		case introNetAfIpv4:
			localAddress  = ipv4AddrToString( connection.LocalAddress.Ipv4 );
			remoteAddress = ipv4AddrToString( connection.RemoteAddress.Ipv4 );
			break;
		case introNetAfIpv6:
			localAddress  = ipv6AddrToString( connection.LocalAddress.Ipv6 );
			remoteAddress = ipv6AddrToString( connection.RemoteAddress.Ipv6 );
			break;
		case introNetAfUnknown:
		default:
			break;
	}
}

#define __case( x )                                                                                                    \
	case x:                                                                                                        \
		return #x;                                                                                             \
		break

const char *introActionToString( INTRO_ACTION action )
{
	switch ( action ) {
		__case( introGuestAllowed );
		__case( introGuestAllowedVirtual );
		__case( introGuestAllowedPatched );
		__case( introGuestNotAllowed );
		__case( introGuestIgnore );
		__case( introGuestRetry );
		default:
			return "unknown";
	}
}

const char *agentEventToString( AGENT_EVENT_TYPE state )
{
	switch ( state ) {
		__case( agentInjected );
		__case( agentInitialized );
		__case( agentStarted );
		__case( agentTerminated );
		__case( agentMessage );
		__case( agentError );
		__case( agentInvalid );
		default:
			return "unknown";
	}
}

std::string violationToString( BYTE violation )
{
	std::string ret;

	ret += ( ( violation & IG_EPT_HOOK_READ ) ? "r" : "-" );
	ret += ( ( violation & IG_EPT_HOOK_WRITE ) ? "w" : "-" );
	ret += ( ( violation & IG_EPT_HOOK_EXECUTE ) ? "x" : "-" );

	return ret;
}

const char *typeToString( INTRO_OBJECT_TYPE state )
{
	switch ( state ) {
		__case( introObjectTypeRaw );
		__case( introObjectTypeInternal );
		__case( introObjectTypeSsdt );
		__case( introObjectTypeFastIoDispatch );
		__case( introObjectTypeDriverObject );
		__case( introObjectTypeKmModule );
		__case( introObjectTypeIdt );
		__case( introObjectTypeGdt );
		__case( introObjectTypeKmUnpack );
		__case( introObjectTypeProcess );
		__case( introObjectTypeUmInternal );
		__case( introObjectTypeUmUnpack );
		__case( introObjectTypeUmHeap );
		__case( introObjectTypeUmStack );
		__case( introObjectTypeUmGenericNxZone );
		__case( introObjectTypeUmModule );
		__case( introObjectTypeDetourRead );
		__case( introObjectTypeTokenPtr );
		__case( introObjectTypeHalDispatchTable );
		__case( introObjectTypeHalIntController );
		__case( introObjectTypeSelfMapEntry );
		__case( introObjectTypeHalHeap );
		__case( introObjectTypeVdso );
		__case( introObjectTypeVsyscall );
		__case( introObjectTypeExTable );
		__case( introObjectTypeVeAgent );
		__case( introObjectTypeIdtr );
		__case( introObjectTypeGdtr );
		__case( introObjectTypeTest );
		__case( introObjectTypeTokenPrivs );
		__case( introObjectTypeSudExec );
		default:
			return "unknown";
	}
}

const char *afFamilyToString( INTRO_NET_AF family )
{
	switch ( family ) {
		__case( introNetAfIpv4 );
		__case( introNetAfIpv6 );
		__case( introNetAfUnknown );
		default:
			return "unknown";
	}
}

const char *netStateToString( INTRO_NET_STATE state )
{
	switch ( state ) {
		__case( introNetStateEstablished );
		__case( introNetStateSynSent );
		__case( introNetStateSynRecv );
		__case( introNetStateFinWait );
		__case( introNetStateFinWait2 );
		__case( introNetStateTimeWait );
		__case( introNetStateClosed );
		__case( introNetStateCloseWait );
		__case( introNetStateLastAck );
		__case( introNetStateListening );
		__case( introNetStateClosing );
		__case( introNetStateNewSynRecv );
		__case( introNetStateDeleteTcb );
		__case( introNetStateUnknown );
		default:
			return "unknown";
	}
}

const char *reasonToString( INTRO_ACTION_REASON reason )
{
	switch ( reason ) {
		__case( introReasonAllowed );
		__case( introReasonAllowedFeedback );
		__case( introReasonSignatureNotMatched );
		__case( introReasonNoException );
		__case( introReasonExtraChecksFailed );
		__case( introReasonExceptionsNotLoaded );
		__case( introReasonInternalError );
		__case( introReasonValueCodeNotMatched );
		__case( introReasonValueNotMatched );
		__case( introReasonExportNotMatched );
		__case( introReasonUnknown );
		default:
			return "unknown";
	}
}

const char *errorStateToString( INTRO_ERROR_STATE errorState )
{
	switch ( errorState ) {
		__case( intErrGuestNotIdentified );
		__case( intErrGuestNotSupported );
		__case( intErrGuestKernelNotFound );
		__case( intErrGuestApiNotFound );
		__case( intErrGuestExportNotFound );
		__case( intErrGuestStructureNotFound );
		__case( intErrUpdateFileNotSupported );
		__case( intErrProcNotProtectedNoMemory );
		__case( intErrProcNotProtectedInternalError );
		default:
			return "unknown";
	}
}

#undef __case
//检查文件名是否有可执行文件的扩展名
bool hasExecutableExtension( const std::string &filename )
{
	size_t pos = filename.rfind( '.' );

	if ( pos == std::string::npos || pos == 0 /* UNIX hidden */ )
		return false;

	std::string extension = filename.substr( pos + 1 );

	return ( extension.compare( "exe" ) == 0 ) || ( extension.compare( "com" ) == 0 );
}

bool disableQueryHeap = false;

} // end of anonymous namespace

#ifdef _DEBUG
std::unique_ptr<std::ofstream> IntrocoreManager::debugOut_;
#endif

extern "C" {

void IntPreinit();

INTSTATUS IntInit( PGLUE_IFACE GlueInterfaceBuffer, PUPPER_IFACE UpperInterface );

INTSTATUS IntUninit();
}
//初始化introcore,设置接口
IntrocoreManager::IntrocoreManager( bdvmi::Driver &driver, bdvmi::EventManager &eventManager,
                                    const std::string &domainName, HvmiSettings &settings )
    : domainName_{ domainName }
    , driver_{ driver }
    , eventManager_{ eventManager }
    , settings_{ settings }
{
	domainUuid_ = driver_.uuid();

	generateSessionId();

	IntPreinit();

	iface_.Version = GLUE_IFACE_VERSION_LATEST;
	iface_.Size    = sizeof( iface_ );

	iface_.QueryGuestInfo = IntQueryGuestInfo;

	iface_.GpaToHpa         = IntGpaToHpa;
	iface_.PhysMemMapToHost = IntPhysMemMapToHost;
	iface_.PhysMemUnmap     = IntPhysMemUnmap;

	iface_.PhysMemGetTypeFromMtrrs = IntGetPhysicalPageTypeFromMtrrs;

	iface_.RegisterCrWriteHandler   = IntRegisterCrWriteHandler;
	iface_.UnregisterCrWriteHandler = IntUnregisterCrWriteHandler;
	iface_.EnableCrWriteExit        = IntEnableCrWriteExit;
	iface_.DisableCrWriteExit       = IntDisableCrWriteExit;

	iface_.GetEPTPageProtection = IntGetEPTPageProtection;
	iface_.SetEPTPageProtection = IntSetEPTPageProtection;
	iface_.EptOptRequestOpen    = IntEptOptRequestOpen;
	iface_.EptOptRegisterHookPage   = IntEptOptRegisterHookPage;
	iface_.EptOptUnregisterHookPage = IntEptOptUnregisterHookPage;
	iface_.RegisterEPTHandler   = IntRegisterEPTHandler;
	iface_.UnregisterEPTHandler = IntUnregisterEPTHandler;

	// #VE
	iface_.SetVeInfoPage         = IntSetVeInfoPage;
	iface_.CreateEPT             = IntCreateEPT;
	iface_.DestroyEPT            = IntDestroyEPT;
	iface_.SwitchEPT             = IntSwitchEPT;
	iface_.GetEPTPageConvertible = IntGetEPTPageConvertible;
	iface_.SetEPTPageConvertible = IntSetEPTPageConvertible;

	iface_.EnableMSRExit        = IntEnableMsrExit;
	iface_.DisableMSRExit       = IntDisableMsrExit;
	iface_.RegisterMSRHandler   = IntRegisterMSRHandler;
	iface_.UnregisterMSRHandler = IntUnregisterMSRHandler;

	iface_.RegisterIntroCallHandler    = IntRegisterIntroCallHandler;
	iface_.UnregisterIntroCallHandler  = IntUnregisterIntroCallHandler;
	iface_.RegisterIntroTimerHandler   = IntRegisterVmxTimerHandler;
	iface_.UnregisterIntroTimerHandler = IntUnregisterVmxTimerHandler;

	iface_.RegisterXcrWriteHandler   = IntRegisterXcrWriteHandler;
	iface_.UnregisterXcrWriteHandler = IntUnregisterXcrWriteHandler;

	iface_.RegisterBreakpointHandler   = IntRegisterBreakpointHandler;
	iface_.UnregisterBreakpointHandler = IntUnregisterBreakpointHandler;

	iface_.ReserveVaSpaceWithPt = ReserveVaSpaceWithPt;

	iface_.InjectTrap                     = InjectTrap;
	iface_.NotifyIntrospectionActivated   = NotifyIntrospectionActivated;
	iface_.NotifyIntrospectionDeactivated = NotifyIntrospectionDeactivated;
	iface_.NotifyIntrospectionDetectedOs  = NotifyIntrospectionDetectedOs;

	iface_.PauseVcpus              = RequestVcpusPause;
	iface_.ResumeVcpus             = RequestVcpusResume;
	iface_.RegisterDtrHandler      = RegisterDescriptorTableHandler;
	iface_.UnregisterDtrHandler    = UnregisterDescriptorTableHandler;
	iface_.SetIntroEmulatorContext = SetIntroEmulatorContext;
	iface_.GetAgentContent         = GetAgentContent;
	iface_.ReleaseBuffer           = ReleaseBuffer;
	iface_.NotifyScanEngines       = NotifyScanEngines;

	iface_.NotifyIntrospectionAlert = IntIntroEventNotify;
	iface_.ToggleRepOptimization    = ToggleRepOptimization;

	iface_.RegisterEventInjectionHandler   = RegisterEventInjectionHandler;
	iface_.UnregisterEventInjectionHandler = UnregisterEventInjectionHandler;
	iface_.NotifyIntrospectionErrorState   = NotifyIntrospectionErrorState;

	iface_.RegisterEnginesResultCallback  = RegisterEnginesResultCallback;
	iface_.UnregisterEnginesResultCalback = UnregisterEnginesResultCalback;

	uface_.Version                = UPPER_IFACE_VERSION_LATEST;
	uface_.Size                   = sizeof( uface_ );
	uface_.TracePrint             = IntTracePrint;
	uface_.MemAllocWithTagAndInfo = MemAllocWithTagAndInfo;
	uface_.MemFreeWithTagAndInfo  = MemFreeWithTagAndInfo;
	uface_.QueryHeapSize          = QueryHeapSize;

	uface_.SpinLockInit    = SpinLockInit;
	uface_.SpinLockUnInit  = SpinLockUnInit;
	uface_.SpinLockAcquire = SpinLockAcquire;
	uface_.SpinLockRelease = SpinLockRelease;

	uface_.RwSpinLockInit             = RwSpinLockInit;
	uface_.RwSpinLockUnInit           = RwSpinLockUnInit;
	uface_.RwSpinLockAcquireShared    = RwSpinLockAcquireShared;
	uface_.RwSpinLockAcquireExclusive = RwSpinLockAcquireExclusive;
	uface_.RwSpinLockReleaseShared    = RwSpinLockReleaseShared;
	uface_.RwSpinLockReleaseExclusive = RwSpinLockReleaseExclusive;

	uface_.BugCheck      = BugCheck;
	uface_.EnterDebugger = IntEnterDebugger;

	g_guestHandle = this;

	INTSTATUS ret = IntInit( &iface_, &uface_ );

	g_introInit = 1;

	if ( !INT_SUCCESS( ret ) ) {
		std::stringstream ss;

		ss << "[" << domainUuid_ << "] IntInit() failed (error: 0x" << std::hex << ret << ")";

		bdvmi::logger << bdvmi::DEBUG << "Domain status: unhooked" << std::flush;

		throw std::runtime_error( ss.str() );
	}

	bdvmi::logger << bdvmi::INFO << "Introcore init complete" << std::flush;

	srand( time( nullptr ) );

	if ( settings_.debugPipes_ )
		debugCommandsThread_.start( &IntrocoreManager::debugCommandsCallback, this );

	disableQueryHeap = settings_.disableQueryHeap_;
	syncEptOptRuntimeEnv();

	// Driver::maxGPFN() computes and caches the MAXGPFN value which is important
	// given the way it operates (maps and unmaps a range of guest pages). We call
	// it here because later the process spawns a number of threads including
	// IntrocoreManager::introTimerCallback() which can access the pages probed
	// by Driver::maxGPFN(), leading to a crash.
	unsigned long long val = 0;
	if ( !driver_.maxGPFN( val ) )
		throw std::runtime_error( "failed to compute MAXGPFN for the guest" );
}
//析构函数，用于在对象销毁时执行清理操作
IntrocoreManager::~IntrocoreManager()
{
	if ( debugCommandsThread_.isRunning() )
		debugCommandsThread_.stop( [&] { stopDebugCommandsThread_ = true; } );

	// Calling this because it needs to shut down the timer thread gracefully
	// regardless of whether full cleanup is possible or not. Otherwise we end
	// up with an unjoined joinable thread and the C++ runtime terminate()s.
	disableIntrocore();

	g_introInit = 0;

	if ( !guestNotRunning_ )
		IntUninit();

	g_guestHandle = nullptr;

	if ( !vmUninitStatusSet_ )
		bdvmi::logger << bdvmi::DEBUG << "Domain status: unhooked" << std::flush;

	bdvmi::logger << bdvmi::INFO << "Introcore shutdown complete" << std::flush;
}
//调用bdvmi中的等待事件接口，正式开始收集事件
void IntrocoreManager::collectEvents()
{
	try {
		while ( introEnabled_ )
			eventManager_.waitForEvents();
	} catch ( const std::exception &e ) {
		bdvmi::logger << bdvmi::ERROR << "Error while collecting events: " << e.what() << std::flush;
	} catch ( ... ) {
		bdvmi::logger << bdvmi::ERROR << "Error while collecting events" << std::flush;
	}
}
//根据操作系统的请求添加或移除受保护的进程
INTSTATUS IntrocoreManager::addRemProtectedProcessByOS( const std::string &process, DWORD ProtectionMask, BOOLEAN Add,
                                                        QWORD id )
{
	INTSTATUS ret = INT_STATUS_SUCCESS;

	if ( isGuestWindows() ) {
		std::u16string u16 = utf8ToUtf16( process.c_str() );

		ret = iface_.AddRemoveProtectedProcessUtf16( this, ( PWCHAR )u16.c_str(), ProtectionMask, Add, id );

		if ( !hasExecutableExtension( process ) ) {
			const std::string exe    = process + ".exe";
			const std::string com    = process + ".com";
			std::u16string    u16exe = utf8ToUtf16( exe.c_str() );
			std::u16string    u16com = utf8ToUtf16( com.c_str() );

			iface_.AddRemoveProtectedProcessUtf16( this, ( PWCHAR )u16exe.c_str(), ProtectionMask, Add,
			                                       id );
			iface_.AddRemoveProtectedProcessUtf16( this, ( PWCHAR )u16com.c_str(), ProtectionMask, Add,
			                                       id );
		}
	} else
		ret = iface_.AddRemoveProtectedProcessUtf8( this, process.c_str(), ProtectionMask, Add, id );

	return ret;
}

std::string IntrocoreManager::generateAgentName() const
{
	static constexpr char alphanum[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	std::string           result     = "bd";

	// ATTENTION: the name should _never_ exceed 14 characters (nul included).
	// Going beyond that will break introcore's agent tagging mechanism inside the guest.
	for ( int i = 0; i < 6; ++i )
		result += alphanum[rand() % ( sizeof( alphanum ) - 1 )];

	if ( isGuestWindows() )
		result += ".exe";

	return result;
}

std::string IntrocoreManager::launcherNameByOS() const
{
	std::string ret;

	switch ( guestType_ ) {
		case introGuestWindows:
			ret = ( guest64_ ? "launcher-64bit.exe" : "launcher-32bit.exe" );
			break;
		case introGuestLinux:
			ret = "launcher-64bit.linux";
			break;
		default:
			break;
	}

	return ret;
}

void IntrocoreManager::setAbortStatus( bool enable )
{
	iface_.SetIntroAbortStatus( this, enable ? TRUE : FALSE );
}

bool IntrocoreManager::disableIntrocore()
{
	bool ret = false;

	postEventAction_ = POST_EVENT_ACTION_NONE;

	stopTimer_ = true;
	if ( timerThread_.joinable() )
		timerThread_.join();

	if ( !introEnabled_ || guestNotRunning_ )
		return true; // already disabled or pointless to try to disable it

	// If the domain is already crashed/destroyed, calling into introcore's disable/uninit path can trigger
	// register queries (via xc_domain_hvm_getcontext_partial) that fail with EINVAL and lead to BugCheck/abort.
	// Probe basic register access first; if it fails, mark the guest as not running and skip the heavy teardown.
	{
		bdvmi::Registers regs;
		if ( !driver_.registers( 0, regs ) ) {
			guestNotRunning_ = true;
			introEnabled_    = false;
			return true;
		}
	}

	eventManager_.stop();
	std::thread collector( &IntrocoreManager::collectEvents, this );

	if ( injectAgentKiller() )
		waitForAgent( 30 );

	int introDisableRetries = 300;

	while ( introDisableRetries-- > 0 ) {
		if ( guestNotRunning_ /* pointless to continue */ ||
		     iface_.DisableIntro( this, 0U ) != INT_STATUS_CANNOT_UNLOAD ) {
			ret = true;
			break;
		}

		if ( introDisableRetries > 0 )
			usleep( 100000 ); // 100 miliseconds
	}

	introEnabled_ = false; // introEnabled_ == false stops the thread loop
	collector.join();

	disableIntroInProgress_ = !ret;
	introEnabled_           = !ret;

	return ret;
}
//用于将指定的实时更新文件映射到内存中，并返回文件的内容和大小
bool IntrocoreManager::mapLiveUpdateFile( const std::string &filename, PBYTE &bytes, DWORD &size )
{
	if ( filename.empty() ) {
		bdvmi::logger << bdvmi::ERROR << "No live update file specified" << std::flush;
		return false;
	}

	size_t liveUpdateHash = 0xBD;

	if ( !liveUpdateHash )
		bdvmi::logger << bdvmi::ERROR << "Failed to compute the hash of '" << filename << "'" << std::flush;
	else if ( liveUpdateHash != liveUpdateHash_ ) {
		bdvmi::logger << bdvmi::INFO << "Loading live update file " << filename << std::flush;

		if ( mapFile( filename, bytes, size ) ) {
			liveUpdateHash_ = liveUpdateHash;
			return true;
		} else
			bdvmi::logger << bdvmi::ERROR << "Could not load live update file " << filename << std::flush;
	}

	return false;
}
//开启新虚拟机通知
bool IntrocoreManager::newGuestNotification()
{
	uint64_t    introspectionOptions;
	std::string liveUpdateFile;

	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		introspectionOptions = settings_.introspectionOptions_;
		liveUpdateFile       = settings_.liveUpdateFile_;
		settings_.oldProtectedProcesses_.clear();
	}

	exceptionsHash_ = 0;

	bdvmi::logger << bdvmi::DEBUG << "Introcore about to be initialized with options " << std::hex << std::showbase
	              << introspectionOptions << ": " << introOptionsToString( introspectionOptions ) << std::flush;

	ScopeTimer sTimer( "Introcore hook" );

	currentCpu_ = 0;

	PBYTE liveUpdateBuf  = nullptr;
	DWORD liveUpdateSize = 0;
//将那个二进制文件？映射到内存中
	mapLiveUpdateFile( liveUpdateFile, liveUpdateBuf, liveUpdateSize );

	// If liveUpdateBuf remains nullptr, NewGuestNotification() will fail, so we don't need to do
	// anything special.
	//调用introapi中的intNewGuestNotification函数，introcore的入口点
	INTSTATUS ret = iface_.NewGuestNotification( this, introspectionOptions, liveUpdateBuf, liveUpdateSize );

	if ( !INT_SUCCESS( ret ) ) {

		if ( guestOSDetected_ && !g_stop ) { // otherwise unsupported
			bdvmi::logger << bdvmi::DEBUG << "Domain status: needs reboot" << std::flush;
			vmUninitStatusSet_ = true;
		}

		bdvmi::logger << bdvmi::ERROR << "NewGuestNotification() failed (error: " << std::hex << std::showbase
		              << ret << ")" << std::flush;
		return false;
	}

	introEnabled_ = true;

	bdvmi::logger << bdvmi::DEBUG << "Domain status: new" << std::flush;

		//
		// Linux rootkit baseline (new persistence format):
		//  - baseline is managed inside introcore and persisted via `!rk_bl_save/!rk_bl_load`
		//    (default: /var/lib/hvmi/baseline/baseline.json + sidecars).
		//  - if rootkit eventing is disabled by policy, skip baseline auto-load to keep startup lightweight.
		//
		if ( introspectionOptions & INTRO_OPT_EVENT_ROOTKIT ) {
			const char *baselinePath = "/var/lib/hvmi/baseline/baseline.json";
			std::ifstream ifs( baselinePath );

			if ( ifs.is_open() ) {
				bdvmi::logger << bdvmi::INFO << "HVMI rootkit baseline: loading baseline from '" << baselinePath
				              << "'" << std::flush;

				const INTSTATUS st = runIntroCommand( "!rk_bl_load" );
				if ( !INT_SUCCESS( st ) ) {
					bdvmi::logger << bdvmi::ERROR
					              << "HVMI rootkit baseline: load failed (0x" << std::hex << std::showbase << st
					              << "); static anchor checks will remain disabled"
					              << std::flush;
					(void)runIntroCommand( "!rk_bl_disable" );
				}
			} else {
				bdvmi::logger << bdvmi::WARNING
				              << "HVMI rootkit baseline: baseline file '" << baselinePath
				              << "' not found; static anchor checks remain disabled. "
				              << "Create it on a clean snapshot using !rk_bl_capture_t0 + !rk_bl_save."
				              << std::flush;
				(void)runIntroCommand( "!rk_bl_disable" );
			}
		} else {
			bdvmi::logger << bdvmi::INFO
			              << "HVMI rootkit baseline: rootkit events are disabled by policy; skipping baseline "
			                 "auto-load and disabling rootkit-heavy runtime checks."
			              << std::flush;
			(void)runIntroCommand( "!rk_bl_disable" );
			(void)runIntroCommand( "!rk_cv_disable" );
			(void)runIntroCommand( "!rk_inline_exec_disable" );
			(void)runIntroCommand( "!rk_detour_wp_disable" );
		}

	updateExceptions();
	applyHookLifecyclePolicies();

	return true;
}
//CR写事件回调函数
INTSTATUS
IntrocoreManager::CRWrite( DWORD CpuNumber, DWORD Cr, QWORD OldValue, QWORD NewValue, const bdvmi::Registers &regs,
                           INTRO_ACTION *Action )
{
	INTSTATUS                ret      = INT_STATUS_UNSUCCESSFUL;
	PFUNC_IntCrWriteCallback callback = crWriteCallback_;

	if ( !callback )
		return INT_STATUS_UNSUCCESSFUL;

	{
		std::lock_guard<std::mutex> lock( cacheMutex_ );
		cacheRegs( CpuNumber, regs );
	} // lock scope

	ret = callback( this, Cr, CpuNumber, OldValue, NewValue, Action );

	std::lock_guard<std::mutex> lock( cacheMutex_ );
	clearRegsCache( CpuNumber );

	return ret;
}
//EPT违规事件回调函数
INTSTATUS
IntrocoreManager::EPTViolation( QWORD PhysicalAddress, QWORD VirtualAddress, WORD View, DWORD CpuNumber,
                                INTRO_ACTION *Action,
                                BYTE Type, const bdvmi::Registers &regs, bdvmi::EmulatorContext &emulatorCtx )
{
	INTSTATUS                     ret      = INT_STATUS_UNSUCCESSFUL;
	PFUNC_IntEPTViolationCallback callback = eptViolationCallback_;

	if ( !callback )
		return INT_STATUS_UNSUCCESSFUL;

	{
		std::lock_guard<std::mutex> lock( cacheMutex_ );
		cacheRegs( CpuNumber, regs );
	} // lock scope

	emulatorCtx_.reset();

	const uint16_t previousViewTls = currentEptViolationViewTls();
	gCurrentEptViolationViewTls    = View;

	const uint32_t previousView = currentEptViolationView_.load( std::memory_order_relaxed );
	currentEptViolationView_.store( View, std::memory_order_relaxed );
	ret = callback( this, PhysicalAddress, 0, VirtualAddress, CpuNumber, Action, Type );
	currentEptViolationView_.store( previousView, std::memory_order_relaxed );
	gCurrentEptViolationViewTls = previousViewTls;

	emulatorCtx = emulatorCtx_;

	std::lock_guard<std::mutex> lock( cacheMutex_ );
	clearRegsCache( CpuNumber );

	return ret;
}
//MSR违规事件回调函数
INTSTATUS
IntrocoreManager::MSRViolation( DWORD Msr, IG_MSR_HOOK_TYPE Flags, INTRO_ACTION *Action, QWORD OriginalValue,
                                QWORD *NewValue, DWORD CpuNumber )
{
	PFUNC_IntMSRViolationCallback callback = msrViolationCallback_;

	if ( !callback )
		return INT_STATUS_UNSUCCESSFUL;

	currentCpu_ = CpuNumber;

	return callback( this, Msr, Flags, Action, OriginalValue, NewValue, CpuNumber );
}
//VMcall事件回调函数
INTSTATUS
IntrocoreManager::VMCALL( DWORD CpuNumber, const bdvmi::Registers &regs )
{
	INTSTATUS                  ret      = INT_STATUS_UNSUCCESSFUL;
	PFUNC_IntIntroCallCallback callback = introCallCallback_;

	if ( callback ) {

		{
			std::lock_guard<std::mutex> lock( cacheMutex_ );
			cacheRegs( CpuNumber, regs );
		} // useful lock scope

		setEip_ = false;

		ret = callback( this, regs.rip, CpuNumber );

		std::lock_guard<std::mutex> lock( cacheMutex_ );
		clearRegsCache( CpuNumber );
		setEip_ = true;
	}

	return ret;
}
//XCR写事件回调函数
INTSTATUS IntrocoreManager::XSETBV( DWORD CpuNumber, INTRO_ACTION *Action )
{
	PFUNC_IntXcrWriteCallback callback = xcrWriteCallback_;

	if ( !callback )
		return INT_STATUS_UNSUCCESSFUL;

	currentCpu_ = CpuNumber;

	return callback( this, CpuNumber, Action );
}
//断点事件回调函数
INTSTATUS IntrocoreManager::breakpoint( DWORD CpuNumber, const bdvmi::Registers &regs, QWORD Gpa )
{
	PFUNC_IntBreakpointCallback callback = breakpointCallback_;

	if ( !callback )
		return INT_STATUS_NOT_INITIALIZED;

	{
		std::lock_guard<std::mutex> lock( cacheMutex_ );
		cacheRegs( CpuNumber, regs );
	} // lock scope

	INTSTATUS ret = callback( this, Gpa, CpuNumber );

	std::lock_guard<std::mutex> lock( cacheMutex_ );
	clearRegsCache( CpuNumber );

	return ret;
}
//事件注入回调函数
INTSTATUS IntrocoreManager::injection( DWORD Vector, QWORD ErrorCode, QWORD Cr2, DWORD CpuNumber,
                                       const bdvmi::Registers &regs )
{
	PFUNC_IntEventInjectionCallback callback = injectionCallback_;

	if ( !callback )
		return INT_STATUS_UNSUCCESSFUL;

	{
		std::lock_guard<std::mutex> lock( cacheMutex_ );
		cacheRegs( CpuNumber, regs );
	} // lock scope

	INTSTATUS ret = callback( this, Vector, ErrorCode, Cr2, CpuNumber );

	std::lock_guard<std::mutex> lock( cacheMutex_ );
	clearRegsCache( CpuNumber );

	return ret;
}
//描述符访问事件回调函数
INTSTATUS IntrocoreManager::descriptorAccess( DWORD CpuNumber, const bdvmi::Registers &regs, DWORD Flags,
                                              INTRO_ACTION *Action )
{
	PFUNC_IntIntroDescriptorTableCallback callback = descriptorCallback_;

	if ( !callback )
		return INT_STATUS_UNSUCCESSFUL;

	{
		std::lock_guard<std::mutex> lock( cacheMutex_ );
		cacheRegs( CpuNumber, regs );
	} // lock scope

	INTSTATUS ret = callback( this, Flags, CpuNumber, Action );

	std::lock_guard<std::mutex> lock( cacheMutex_ );
	clearRegsCache( CpuNumber );

	return ret;
}
//生成一个新的会话ID
void IntrocoreManager::generateSessionId()
{
	uint32_t startTime = driver_.startTime();

	if ( startTime == ( uint32_t )-1 ) {
		bdvmi::logger << bdvmi::ERROR << "Could not retrieve guest start time!" << std::flush;
		return;
	}

	bdvmi::logger << bdvmi::INFO << "Guest start time: " << std::dec << startTime << std::flush;

	// sessionId_ = ??
}
//注入一个进程代理
bool IntrocoreManager::injectAgent( const Tool & /* agent */ )
{
	bdvmi::logger << bdvmi::ERROR << "Agent injection is not supported yet!" << std::flush;

	return false;
}
//注入日志收集器
bool IntrocoreManager::injectLogCollector( const Tool &tool, bool getStdout )
{
	if ( disableIntroInProgress_ )
		return false;

	std::string file = getStdout ? stdoutFile() : tool.logs_.logFile_;
	std::string args = tool.logs_.deleteLogFiles_ ? "-rmlogs " : "";

	args += file;

	availableLogDiskSpace_ = true;

	if ( file.empty() ) {
		bdvmi::logger << bdvmi::WARNING << "No log file specified for tool " << tool.toolId_ << std::flush;
		return false;
	}

	agentName_ = generateAgentName();

	bdvmi::logger << bdvmi::DEBUG << "Log gatherer arguments for tool " << tool.toolId_ << ": " << args
	              << std::flush;

	INTSTATUS ret = iface_.InjectProcessAgent( this, IG_AGENT_TAG_LOG_GATHER_TOOL, nullptr, 0, agentName_.c_str(),
	                                           args.c_str() );

	if ( ret == INT_STATUS_SUCCESS ) {
		isAgentRunning_ = true;
		return true;
	}

	return false;
}
//注入一个进程代理杀手
bool IntrocoreManager::injectAgentKiller()
{
	if ( guestNotRunning_ || disableIntroInProgress_ )
		return false;

	agentName_ = generateAgentName();

	killerInjected_ = killerInitialized_ = killerStarted_ = false;

	INTSTATUS ret =
	    iface_.InjectProcessAgent( this, IG_AGENT_TAG_AGENT_KILLER_TOOL, nullptr, 0, agentName_.c_str(), nullptr );

	if ( ret == INT_STATUS_SUCCESS ) {
		isAgentRunning_ = true;
		return true;
	}

	return false;
}

bool IntrocoreManager::injectAgent( const std::string &exeFile, const std::string &exeName, DWORD agentTag,
                                    const std::string &args, const std::string &archiveFile,
                                    const std::string &archiveName )
{
	if ( guestNotRunning_ || disableIntroInProgress_ )
		return false;

	PBYTE archBytes, exeBytes;
	DWORD archSize, exeSize;

	if ( !mapFile( exeFile, exeBytes, exeSize ) )
		return false;

	if ( !archiveFile.empty() ) {

		if ( !mapFile( archiveFile, archBytes, archSize ) ) {
			munmap( exeBytes, exeSize );
			return false;
		}

		INTSTATUS ret = iface_.InjectFileAgent( this, archBytes, archSize, archiveName.c_str() );
		if ( !INT_SUCCESS( ret ) ) {
			bdvmi::logger << bdvmi::ERROR << "Could not inject agent file!" << std::flush;
			munmap( archBytes, archSize );
			munmap( exeBytes, exeSize );
			return false;
		}
	}

	INTSTATUS ret = iface_.InjectProcessAgent( this, agentTag, exeBytes, exeSize, exeName.c_str(), args.c_str() );

	if ( ret == INT_STATUS_SUCCESS ) {
		isAgentRunning_ = true;
		return true;
	}

	// InjectProcessAgent() failed. If it wouldn't had, we wouldn't have needed to call munmap()
	// here - introcore has a dedicated unmap callback for successful agent injection.
	munmap( exeBytes, exeSize );

	return false;
}
//请求虚拟机信息，主要信息有寄存器信息、IDT信息、CS类型信息、寄存器状态信息
INTSTATUS IntrocoreManager::IntQueryGuestInfo( void *GuestHandle, DWORD InfoClass, void *InfoParam, void *Buffer,
                                               DWORD BufferLength )
{
	IntrocoreManager *pim  = static_cast<IntrocoreManager *>( GuestHandle );
	INTSTATUS         ret  = INT_STATUS_SUCCESS;
	unsigned long     vcpu = reinterpret_cast<unsigned long>( InfoParam );

	FAIL_IF_FUZZING();

	if ( vcpu == IG_CURRENT_VCPU )
		vcpu = pim->currentCpu_;

	switch ( InfoClass ) {

		case IG_QUERY_INFO_CLASS_READ_MSR: {
			PIG_QUERY_MSR __msr = static_cast<PIG_QUERY_MSR>( Buffer );

			if ( sizeof( *__msr ) != BufferLength ) {
				bdvmi::logger << bdvmi::ERROR << "MSR BufferLength is not correct! (" << std::dec
				              << sizeof( *__msr ) << ", " << BufferLength << ")" << std::flush;

				ret = INT_STATUS_UNSUCCESSFUL;
				break;
			}

			bdvmi::Registers            regs;
			std::lock_guard<std::mutex> lock( pim->cacheMutex_ );

				if ( pim->driver_.isMsrCached( __msr->MsrId ) && pim->regsCached( vcpu ) )
					regs = pim->vcpuRegsCache_[vcpu].second;
				else if ( !pim->driver_.registers( vcpu, regs ) ) {
					// During guest shutdown/reboot the domain may already be gone; returning failure here
					// can trigger an introcore BugCheck (IntGetGprs hard-fails on query errors).
					// Provide zeroed registers in that case so teardown can complete gracefully.
					if ( !pim->guestNotRunning_ )
						return INT_STATUS_UNSUCCESSFUL;
					regs = bdvmi::Registers{};
				}

			switch ( __msr->MsrId ) {
				case IG_IA32_SYSENTER_CS:
					__msr->Value = regs.sysenter_cs;
					break;
				case IG_IA32_SYSENTER_ESP:
					__msr->Value = regs.sysenter_esp;
					break;
				case IG_IA32_SYSENTER_EIP:
					__msr->Value = regs.sysenter_eip;
					break;
				case IG_IA32_EFER:
					__msr->Value = regs.msr_efer;
					break;
				case IG_IA32_LSTAR:
					__msr->Value = regs.msr_lstar;
					break;
				case IG_IA32_FS_BASE:
					__msr->Value = regs.fs_base;
					break;
				case IG_IA32_GS_BASE:
					__msr->Value = regs.gs_base;
					break;
				case IG_IA32_STAR:
					__msr->Value = regs.msr_star;
					break;
				case IG_IA32_PAT:
					__msr->Value = regs.msr_pat;
					break;
				case IG_IA32_KERNEL_GS_BASE:
					__msr->Value = regs.shadow_gs;
					break;
				case IG_IA32_MISC_ENABLE:
				case IG_IA32_MC0_CTL:
				default:
					return INT_STATUS_UNSUCCESSFUL;
			}

			break;
		}

		case IG_QUERY_INFO_CLASS_IDT: {
			uint64_t *       idt_base = static_cast<uint64_t *>( Buffer );
			bdvmi::Registers regs;

				if ( !pim->driver_.registers( vcpu, regs ) ) {
					if ( !pim->guestNotRunning_ )
						return INT_STATUS_UNSUCCESSFUL;
					regs = bdvmi::Registers{};
				}

			if ( sizeof( *idt_base ) != BufferLength ) {
				bdvmi::logger << bdvmi::ERROR << "IDT BufferLength is not correct! (" << std::dec
				              << sizeof( *idt_base ) << ", " << BufferLength << ")" << std::flush;

				ret = INT_STATUS_UNSUCCESSFUL;
				break;
			}

			*idt_base = regs.idtr_base;

			break;
		}

		case IG_QUERY_INFO_CLASS_CS_TYPE: {
			uint32_t *                  cs_type = static_cast<uint32_t *>( Buffer );
			bdvmi::Registers            regs;
			std::lock_guard<std::mutex> lock( pim->cacheMutex_ );

				if ( pim->regsCached( vcpu ) )
					regs = pim->vcpuRegsCache_[vcpu].second;
				else if ( !pim->driver_.registers( vcpu, regs ) ) {
					if ( !pim->guestNotRunning_ )
						return INT_STATUS_UNSUCCESSFUL;
					regs = bdvmi::Registers{};
				}

			if ( sizeof( *cs_type ) != BufferLength ) {
				bdvmi::logger << bdvmi::ERROR << "CS_TYPE BufferLength is not correct! (" << std::dec
				              << sizeof( *cs_type ) << ", " << BufferLength << ")" << std::flush;

				ret = INT_STATUS_UNSUCCESSFUL;
				break;
			}

			switch ( regs.guest_x86_mode ) {
				case bdvmi::Registers::CS_TYPE_16:
					*cs_type = IG_CS_TYPE_16B;
					break;

				case bdvmi::Registers::CS_TYPE_32:
					*cs_type = IG_CS_TYPE_32B;
					break;

				case bdvmi::Registers::CS_TYPE_64:
					*cs_type = IG_CS_TYPE_64B;
					break;

				case bdvmi::Registers::ERROR:
				default:
					ret = INT_STATUS_UNSUCCESSFUL;
					break;
			}

			break;
		}

		case IG_QUERY_INFO_CLASS_REGISTER_STATE:
		case IG_QUERY_INFO_CLASS_REGISTER_STATE_GPRS: {
			PIG_ARCH_REGS               introArch = static_cast<PIG_ARCH_REGS>( Buffer );
			bdvmi::Registers            regs;
			std::lock_guard<std::mutex> lock( pim->cacheMutex_ );

				if ( InfoClass == IG_QUERY_INFO_CLASS_REGISTER_STATE_GPRS && pim->regsCached( vcpu ) )
					regs = pim->vcpuRegsCache_[vcpu].second;
				else if ( !pim->driver_.registers( vcpu, regs ) ) {
					// Avoid triggering introcore BugCheck on reboot/destroy paths: when the domain is
					// already gone, register queries may fail with EINVAL; return dummy regs instead.
					if ( !pim->guestNotRunning_ )
						return INT_STATUS_UNSUCCESSFUL;
					regs = bdvmi::Registers{};
				}

			introArch->Rax      = regs.rax;
			introArch->Rcx      = regs.rcx;
			introArch->Rdx      = regs.rdx;
			introArch->Rbx      = regs.rbx;
			introArch->Rsp      = regs.rsp;
			introArch->Rbp      = regs.rbp;
			introArch->Rsi      = regs.rsi;
			introArch->Rdi      = regs.rdi;
			introArch->R8       = regs.r8;
			introArch->R9       = regs.r9;
			introArch->R10      = regs.r10;
			introArch->R11      = regs.r11;
			introArch->R12      = regs.r12;
			introArch->R13      = regs.r13;
			introArch->R14      = regs.r14;
			introArch->R15      = regs.r15;
			introArch->Flags    = regs.rflags;
			introArch->Rip      = regs.rip;
			introArch->IdtLimit = regs.idtr_limit;
			introArch->IdtBase  = regs.idtr_base;
			introArch->GdtLimit = regs.gdtr_limit;
			introArch->GdtBase  = regs.gdtr_base;
			introArch->Cr0      = regs.cr0;
			introArch->Cr2      = regs.cr2;
			introArch->Cr3      = regs.cr3;
			introArch->Cr4      = regs.cr4;

			break;
		}

		case IG_QUERY_INFO_CLASS_SET_REGISTERS: {
			PIG_ARCH_REGS               introArch = static_cast<PIG_ARCH_REGS>( Buffer );
			bdvmi::Registers            regs;
			std::lock_guard<std::mutex> lock( pim->cacheMutex_ );

			if ( pim->regsCached( vcpu ) )
				regs = pim->vcpuRegsCache_[vcpu].second;

			regs.rax    = introArch->Rax;
			regs.rcx    = introArch->Rcx;
			regs.rdx    = introArch->Rdx;
			regs.rbx    = introArch->Rbx;
			regs.rsp    = introArch->Rsp;
			regs.rbp    = introArch->Rbp;
			regs.rsi    = introArch->Rsi;
			regs.rdi    = introArch->Rdi;
			regs.r8     = introArch->R8;
			regs.r9     = introArch->R9;
			regs.r10    = introArch->R10;
			regs.r11    = introArch->R11;
			regs.r12    = introArch->R12;
			regs.r13    = introArch->R13;
			regs.r14    = introArch->R14;
			regs.r15    = introArch->R15;
			regs.rip    = introArch->Rip;
			regs.rflags = introArch->Flags;

			if ( !pim->driver_.setRegisters( vcpu, regs, pim->setEip_, true ) )
				return INT_STATUS_UNSUCCESSFUL;

			if ( pim->regsCached( vcpu ) )
				pim->vcpuRegsCache_[vcpu].second = regs;

			break;
		}

		case IG_QUERY_INFO_CLASS_CPU_COUNT: {
			DWORD *pCpuCount = static_cast<DWORD *>( Buffer );

			if ( pim->cachedCpuCount_ == 0 ) {
				unsigned int count = 0;

				if ( !pim->driver_.cpuCount( count ) )
					return INT_STATUS_UNSUCCESSFUL;

				pim->cachedCpuCount_ = count;
			}

			*pCpuCount = pim->cachedCpuCount_;

			break;
		}

		case IG_QUERY_INFO_CLASS_TSC_SPEED: {
			QWORD *pTscSpeed = static_cast<QWORD *>( Buffer );

			unsigned long long speed;
			if ( !pim->driver_.tscSpeed( speed ) )
				return INT_STATUS_UNSUCCESSFUL;

			*pTscSpeed = speed;

			break;
		}

		case IG_QUERY_INFO_CLASS_CURRENT_TID:
			*static_cast<DWORD *>( Buffer ) = pim->currentCpu_;
			break;

		case IG_QUERY_INFO_CLASS_CS_RING: {
			DWORD *          csRing = static_cast<DWORD *>( Buffer );
			bdvmi::Registers regs;

				if ( pim->regsCached( vcpu ) )
					regs = pim->vcpuRegsCache_[vcpu].second;
				else if ( !pim->driver_.registers( vcpu, regs ) ) {
					if ( !pim->guestNotRunning_ )
						return INT_STATUS_UNSUCCESSFUL;
					regs = bdvmi::Registers{};
				}

			*csRing = ( regs.cs_arbytes >> 5 ) & 3;

			break;
		}

		case IG_QUERY_INFO_CLASS_SEG_REGISTERS: {
			PIG_SEG_REGS     isr = static_cast<PIG_SEG_REGS>( Buffer );
			bdvmi::Registers regs;

			/*
			    This should be infrequent, so don't
			    cache it. Caching it would further increase the size of a
			    mem_event (by sizeof(INTRO_SEG_REGS)), requiring _much_
			    more space in the ring buffer.
			*/
				if ( !pim->driver_.registers( vcpu, regs ) ) {
					if ( !pim->guestNotRunning_ )
						return INT_STATUS_UNSUCCESSFUL;
					regs = bdvmi::Registers{};
				}

			isr->CsBase     = regs.cs_base;
			isr->CsLimit    = regs.cs_limit;
			isr->CsSelector = regs.cs_sel;
			isr->CsAr       = regs.cs_arbytes;
			isr->SsBase     = regs.ss_base;
			isr->SsLimit    = regs.ss_limit;
			isr->SsSelector = regs.ss_sel;
			isr->SsAr       = regs.ss_arbytes;
			isr->DsBase     = regs.ds_base;
			isr->DsLimit    = regs.ds_limit;
			isr->DsSelector = regs.ds_sel;
			isr->DsAr       = regs.ds_arbytes;
			isr->EsBase     = regs.es_base;
			isr->EsLimit    = regs.es_limit;
			isr->EsSelector = regs.es_sel;
			isr->EsAr       = regs.es_arbytes;
			isr->FsBase     = regs.fs_base;
			isr->FsLimit    = regs.fs_limit;
			isr->FsSelector = regs.fs_sel;
			isr->FsAr       = regs.fs_arbytes;
			isr->GsBase     = regs.gs_base;
			isr->GsLimit    = regs.gs_limit;
			isr->GsSelector = regs.gs_sel;
			isr->GsAr       = regs.gs_arbytes;

			break;
		}

		case IG_QUERY_INFO_CLASS_XSAVE_SIZE: {
			DWORD *xsave_size = static_cast<DWORD *>( Buffer );
			size_t size       = 0;

			if ( !pim->driver_.getXSAVESize( vcpu, size ) )
				return INT_STATUS_UNSUCCESSFUL;

			*xsave_size = size;

			break;
		}

		case IG_QUERY_INFO_CLASS_XSAVE_AREA: {
			PIG_XSAVE_AREA xsave_area = static_cast<PIG_XSAVE_AREA>( Buffer );

			memset( xsave_area, 0, BufferLength );

			if ( !pim->driver_.getXSAVEArea( vcpu, xsave_area, BufferLength ) )
				return INT_STATUS_UNSUCCESSFUL;

			break;
		}

		case IG_QUERY_INFO_CLASS_MAX_GPFN: {
			QWORD *            pMaxGPFN = static_cast<QWORD *>( Buffer );
			unsigned long long maxGPFN;

			if ( !pim->driver_.maxGPFN( maxGPFN ) )
				return INT_STATUS_UNSUCCESSFUL;

			*pMaxGPFN = maxGPFN;

			break;
		}

		case IG_QUERY_INFO_CLASS_EPTP_INDEX: {
			DWORD *eptpIndex = static_cast<DWORD *>( Buffer );

			*eptpIndex = pim->driver_.eptpIndex( vcpu );

			break;
		}

		case IG_QUERY_INFO_CLASS_VE_SUPPORT: {
			BOOLEAN *state = static_cast<BOOLEAN *>( Buffer );

			*state = pim->driver_.veSupported();

			if ( *state )
				bdvmi::logger << bdvmi::INFO << "We can use #VE with this guest" << std::flush;
			else
				bdvmi::logger << bdvmi::WARNING << "No #VE support!" << std::flush;

			break;
		}

		case IG_QUERY_INFO_CLASS_VMFUNC_SUPPORT: {
			BOOLEAN *state = static_cast<BOOLEAN *>( Buffer );

			*state = pim->driver_.vmfuncSupported();

			if ( *state )
				bdvmi::logger << bdvmi::INFO << "We can use VMFUNC with this guest" << std::flush;
			else
				bdvmi::logger << bdvmi::WARNING << "No VMFUNC support!" << std::flush;

			break;
		}

		case IG_QUERY_INFO_CLASS_DTR_SUPPORT: {
			BOOLEAN *state = static_cast<BOOLEAN *>( Buffer );

			*state = pim->driver_.dtrEventsSupported();

			if ( *state )
				bdvmi::logger << bdvmi::INFO << "DTR events supported" << std::flush;
			else
				bdvmi::logger << bdvmi::WARNING << "DTR events not supported" << std::flush;

			break;
		}

		case IG_QUERY_INFO_CLASS_SPP_SUPPORT: {
			BOOLEAN *state = static_cast<BOOLEAN *>( Buffer );

			*state = pim->driver_.sppSupported();

			break;
		}

		case IG_QUERY_INFO_CLASS_GET_XCR0: {
			QWORD *  xcr0 = static_cast<QWORD *>( Buffer );
			uint64_t val  = 0;

			if ( !pim->driver_.getXCR0( vcpu, val ) ) {
				bdvmi::logger << bdvmi::WARNING << "Failed to retrieve XCR0" << std::flush;
				return INT_STATUS_UNSUCCESSFUL;
			}

			*xcr0 = val;

			break;
		}

		case IG_QUERY_INFO_CLASS_GDT:
		default:
			// Unsupported
			ret = INT_STATUS_UNSUCCESSFUL;
			break;
	}

	return ret;
}

INTSTATUS IntrocoreManager::IntGpaToHpa( void * /* GuestHandle */, QWORD /* Gpa */, QWORD * /* Hpa */ )
{
	// Implemented.
	return INT_STATUS_UNSUCCESSFUL;
}
//将物理地址映射到主机地址
INTSTATUS IntrocoreManager::IntPhysMemMapToHost( void *GuestHandle, QWORD PhysAddress, DWORD Length, DWORD Flags,
                                                 void **HostPtr )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	FAIL_IF_FUZZING();

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	bdvmi::MapReturnCode mrc = pim->driver_.mapPhysMemToHost( PhysAddress, Length, Flags, *HostPtr );

	switch ( mrc ) {
		case bdvmi::MAP_SUCCESS:
			return INT_STATUS_SUCCESS;

		case bdvmi::MAP_PAGE_NOT_PRESENT:
			return INT_STATUS_PAGE_NOT_PRESENT;

		case bdvmi::MAP_INVALID_PARAMETER:
		case bdvmi::MAP_FAILED_GENERIC:
		default:
			return INT_STATUS_UNSUCCESSFUL;
	}
}
//取消物理地址映射
INTSTATUS IntrocoreManager::IntPhysMemUnmap( void *GuestHandle, void **HostPtr )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->driver_.unmapPhysMem( *HostPtr ) )
		return INT_STATUS_UNSUCCESSFUL;

	*HostPtr = nullptr;
	return INT_STATUS_SUCCESS;
}
//获取物理页类型
INTSTATUS IntrocoreManager::IntGetPhysicalPageTypeFromMtrrs( void *GuestHandle, QWORD Gpa, IG_MEMTYPE *MemType )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	uint8_t type = 0;
	if ( !pim->driver_.mtrrType( Gpa, type ) )
		return INT_STATUS_UNSUCCESSFUL;

	*MemType = static_cast<IG_MEMTYPE>( type );

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntRegisterCrWriteHandler( void *GuestHandle, PFUNC_IntCrWriteCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->crWriteCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntUnregisterCrWriteHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->crWriteCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntRegisterBreakpointHandler( void *GuestHandle, PFUNC_IntBreakpointCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.enableBreakpointEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->breakpointCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntUnregisterBreakpointHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.disableBreakpointEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->breakpointCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntEnableCrWriteExit( void *GuestHandle, DWORD Cr )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	return ( pim->eventManager_.enableCrEvents( Cr ) ? INT_STATUS_SUCCESS : INT_STATUS_UNSUCCESSFUL );
}

INTSTATUS IntrocoreManager::IntDisableCrWriteExit( void *GuestHandle, DWORD Cr )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	return ( pim->eventManager_.disableCrEvents( Cr ) ? INT_STATUS_SUCCESS : INT_STATUS_UNSUCCESSFUL );
}
//获取指定的EPT页面的保护属性
INTSTATUS IntrocoreManager::IntGetEPTPageProtection( void *GuestHandle, DWORD EptIndex, QWORD Address, BYTE *Read,
                                                     BYTE *Write, BYTE *Execute )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	bool r = false, w = false, x = false;
	if ( !pim->driver_.getPageProtection( static_cast<unsigned long>( Address ), r, w, x, EptIndex ) )
		return INT_STATUS_UNSUCCESSFUL;

	*Read    = ( r ? 1 : 0 );
	*Write   = ( w ? 1 : 0 );
	*Execute = ( x ? 1 : 0 );

	return INT_STATUS_SUCCESS;
}
//设置指定的EPT页面的保护属性
INTSTATUS IntrocoreManager::IntSetEPTPageProtection( void *GuestHandle, DWORD EptIndex, QWORD Address, BYTE Read,
                                                     BYTE Write, BYTE Execute )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	bool r = Read, w = Write, x = Execute;
	if ( !pim->driver_.setPageProtection( static_cast<unsigned long>( Address ), r, w, x, EptIndex ) )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntEptOptRequestOpen( void *GuestHandle, DWORD EptIndex, QWORD Address,
                                                  IG_EPT_ACCESS Access, DWORD WindowMs, DWORD Reason,
                                                  DWORD Family )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );
	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	const uint32_t accessMask = static_cast<uint32_t>( Access ) & 0x7U;
	if ( accessMask == 0U )
		return INT_STATUS_INVALID_PARAMETER_4;

	// Best-effort lifecycle policy gating on explicit OPEN requests.
	uint32_t familyClass = static_cast<uint32_t>( Family );
	if ( familyClass == eptOptFamilyUnknown )
		familyClass = deferredVerifyReasonFamily( static_cast<uint32_t>( Reason ) );
	if ( familyClass == eptOptFamilyUnknown ) {
		if ( ( accessMask & 0x4U ) != 0U )
			familyClass = eptOptFamilyInlineExec;
		else if ( ( accessMask & 0x2U ) != 0U )
			familyClass = eptOptFamilyGenericWrite;
		else if ( ( accessMask & 0x1U ) != 0U )
			familyClass = eptOptFamilyGenericRead;
	}

	HookLifecycleMode lifecycleMode = defaultHookLifecycleModeForFamily( familyClass );
	{
		std::lock_guard<std::mutex> lock( pim->hookLifecycleMutex_ );
		const auto it = pim->hookLifecycleEffectiveModeByFamily_.find( familyClass );
		if ( it != pim->hookLifecycleEffectiveModeByFamily_.end() ) {
			lifecycleMode = static_cast<HookLifecycleMode>( it->second );
		}
	}

	// Keep lifecycle semantics consistent with hard-mode behavior:
	// only DEFERRED_VERIFY is allowed to request OPEN.
	if ( lifecycleMode == HookLifecycleMode::PeriodicOnly || lifecycleMode == HookLifecycleMode::Strict ||
	     lifecycleMode == HookLifecycleMode::OneShot )
		return INT_STATUS_NOT_SUPPORTED;

	// Honor IG_CURRENT_EPT (0xFFFFFFFF) by using the view from the currently dispatched EPT violation.
	// This keeps introcore call-sites simple and avoids relying on per-VCPU view bookkeeping.
	uint16_t view = static_cast<uint16_t>( EptIndex & 0xFFFFU );
	if ( EptIndex == IG_CURRENT_EPT ) {
		view = currentEptViolationViewTls();
		if ( view == kEptOptAnyView )
			view = static_cast<uint16_t>( pim->currentEptViolationView_.load( std::memory_order_relaxed ) & 0xFFFFU );
		// Fail closed if no reliable view is available; opening view 0 could target the wrong EPT.
		if ( view == 0xFFFFU )
			return INT_STATUS_NOT_SUPPORTED;
	}
	const uint64_t gfn  = Address >> 12;

	if ( pim->eventManager_.requestEptOpen( view, gfn, accessMask, static_cast<uint32_t>( WindowMs ),
	                                        static_cast<uint32_t>( Reason ), static_cast<uint32_t>( Family ) ) )
	{
		if ( lifecycleMode == HookLifecycleMode::OneShot ) {
			pim->handleHookLifecycleTrigger( familyClass, view, gfn, accessMask );
		}
		return INT_STATUS_SUCCESS;
	}

	return INT_STATUS_NOT_SUPPORTED;
}

INTSTATUS IntrocoreManager::IntEptOptRegisterHookPage( void *GuestHandle, DWORD EptIndex, QWORD Address,
                                                       IG_EPT_ACCESS Access, DWORD Family, DWORD Mode )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );
	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	std::lock_guard<std::mutex> registrationLock( pim->hookLifecycleRegistrationMutex_ );

	const uint32_t accessMask = static_cast<uint32_t>( Access ) & 0x7U;
	if ( accessMask == 0U )
		return INT_STATUS_INVALID_PARAMETER_4;

	uint16_t view = static_cast<uint16_t>( EptIndex & 0xFFFFU );
	if ( EptIndex == IG_CURRENT_EPT ) {
		view = currentEptViolationViewTls();
		if ( view == kEptOptAnyView )
			view = static_cast<uint16_t>( pim->currentEptViolationView_.load( std::memory_order_relaxed ) & 0xFFFFU );
		if ( view == kEptOptAnyView )
			return INT_STATUS_NOT_SUPPORTED;
	}

	const uint64_t gfn = Address >> 12;
	const uint32_t familyClass = static_cast<uint32_t>( Family );
	const uint32_t requestedMode = static_cast<uint32_t>( Mode );
	uint32_t       effectiveMode = requestedMode;

	// Resolve per-family lifecycle policy to keep libbdvmi contract strictness consistent with runtime policy.
	if ( familyClass != eptOptFamilyUnknown ) {
		HvmiSettings::EptOptConfig cfg;
		std::unordered_map<uint32_t, std::string> modeOverrides;
		{
			std::lock_guard<std::mutex> guard( pim->settings_.mutex_ );
			cfg = pim->settings_.eptOpt_;
		}
		{
			std::lock_guard<std::mutex> lock( pim->deferredVerifyPolicyMutex_ );
			modeOverrides = pim->deferredVerifyFamilyModeOverrides_;
		}

		const HookLifecycleMode resolved = resolveHookLifecycleModeForFamily( cfg, modeOverrides, familyClass );
		effectiveMode = hookLifecycleModeToWireValue( resolved );
	}

	const IntrocoreManager::HookLifecycleRegistrationKey key{
		view, gfn, accessMask, familyClass, requestedMode,
	};
	{
		std::lock_guard<std::mutex> lock( pim->hookLifecycleMutex_ );
		const auto it = pim->hookLifecycleRegistrationModesByKey_.find( key );
		if ( it != pim->hookLifecycleRegistrationModesByKey_.end() && it->second.refs > 0U ) {
			// Keep mode stable while refs are active; apply policy mode changes once this key drains.
			effectiveMode = it->second.effectiveMode;
		}
	}

	if ( !pim->eventManager_.registerEptHookPage( view, gfn, accessMask, familyClass, effectiveMode ) )
	{
		return INT_STATUS_NOT_SUPPORTED;
	}

	{
		std::lock_guard<std::mutex> lock( pim->hookLifecycleMutex_ );
		auto &entry = pim->hookLifecycleRegistrationModesByKey_[key];
		if ( entry.refs == 0U ) {
			entry.effectiveMode = effectiveMode;
		}
		++entry.refs;
	}

	// Feed a best-effort (view,gfn,access)->family hint table used by libbdvmi hot-page attribution.
	// This is complementary to the EPT violation-based hints and helps when hooks are installed
	// before the first violations (or when violations are suppressed due to OPEN windows).
	if ( static_cast<uint32_t>( Family ) != eptOptFamilyUnknown ) {
		HvmiSettings::EptOptConfig cfg;
		{
			std::lock_guard<std::mutex> guard( pim->settings_.mutex_ );
			cfg = pim->settings_.eptOpt_;
		}

		const uint64_t ts = monotonicMsNow();
		const uint64_t hintTtlMs = std::max<uint64_t>( 5000U, static_cast<uint64_t>( cfg.slidingWindowMs ) * 4U );
		const size_t cap = std::max<size_t>( 16384U, static_cast<size_t>( cfg.maxPages ) * 8U );

		std::lock_guard<std::mutex> lock( pim->deferredVerifyPolicyMutex_ );
		pim->pruneDeferredVerifyFamilyHintsLocked( ts, hintTtlMs, cap );
		pim->seedDeferredVerifyFamilyHintLocked(
		    view, gfn, accessMask, static_cast<uint32_t>( Family ), ts );
		pim->pruneDeferredVerifyFamilyHintsLocked( ts, hintTtlMs, cap );
	}

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntEptOptUnregisterHookPage( void *GuestHandle, DWORD EptIndex, QWORD Address,
                                                         IG_EPT_ACCESS Access, DWORD Family, DWORD Mode )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );
	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	std::lock_guard<std::mutex> registrationLock( pim->hookLifecycleRegistrationMutex_ );

	const uint32_t accessMask = static_cast<uint32_t>( Access ) & 0x7U;
	if ( accessMask == 0U )
		return INT_STATUS_INVALID_PARAMETER_4;

	uint16_t view = static_cast<uint16_t>( EptIndex & 0xFFFFU );
	if ( EptIndex == IG_CURRENT_EPT ) {
		view = currentEptViolationViewTls();
		if ( view == kEptOptAnyView )
			view = static_cast<uint16_t>( pim->currentEptViolationView_.load( std::memory_order_relaxed ) & 0xFFFFU );
		if ( view == kEptOptAnyView )
			return INT_STATUS_NOT_SUPPORTED;
	}

	const uint64_t gfn = Address >> 12;
	const uint32_t familyClass = static_cast<uint32_t>( Family );
	const uint32_t requestedMode = static_cast<uint32_t>( Mode );
	uint32_t       modeUsed = requestedMode;

	const IntrocoreManager::HookLifecycleRegistrationKey key{ view, gfn, accessMask, familyClass, requestedMode };
	{
		std::lock_guard<std::mutex> lock( pim->hookLifecycleMutex_ );
		const auto it = pim->hookLifecycleRegistrationModesByKey_.find( key );
		if ( it != pim->hookLifecycleRegistrationModesByKey_.end() ) {
			modeUsed = it->second.effectiveMode;
		}
	}

	if ( !pim->eventManager_.unregisterEptHookPage( view, gfn, accessMask, familyClass, modeUsed ) )
	{
		if ( modeUsed == requestedMode ||
		     !pim->eventManager_.unregisterEptHookPage( view, gfn, accessMask, familyClass, requestedMode ) )
		{
			return INT_STATUS_NOT_SUPPORTED;
		}

		modeUsed = requestedMode;
	}

	{
		std::lock_guard<std::mutex> lock( pim->hookLifecycleMutex_ );
		const auto it = pim->hookLifecycleRegistrationModesByKey_.find( key );
		if ( it != pim->hookLifecycleRegistrationModesByKey_.end() ) {
			if ( it->second.effectiveMode != modeUsed || it->second.refs <= 1U ) {
				pim->hookLifecycleRegistrationModesByKey_.erase( it );
			} else {
				--( it->second.refs );
			}
		}
	}

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntSetVeInfoPage( void *GuestHandle, DWORD CpuNumber, QWORD VeInfoGpa )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( VeInfoGpa != ~0UL ) { // INVALID_GFN
		if ( !pim->driver_.setVEInfoPage( CpuNumber, VeInfoGpa ) )
			return INT_STATUS_UNSUCCESSFUL;
	} else if ( !pim->driver_.disableVE( CpuNumber ) )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntCreateEPT( void *GuestHandle, DWORD *EptIndex )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	unsigned short index = 0;

	if ( !pim || !pim->driver_.createEPT( index ) )
		return INT_STATUS_UNSUCCESSFUL;

	*EptIndex = index;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntDestroyEPT( void *GuestHandle, DWORD EptIndex )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim || !pim->driver_.destroyEPT( EptIndex ) )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntSwitchEPT( void *GuestHandle, DWORD NewEptIndex )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim || !pim->driver_.switchEPT( NewEptIndex ) )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntGetEPTPageConvertible( void *GuestHandle, DWORD EptIndex, QWORD Address,
                                                      BOOLEAN *Convertible )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	bool conv;

	if ( !pim || !pim->driver_.getEPTPageConvertible( EptIndex, Address, conv ) )
		return INT_STATUS_UNSUCCESSFUL;

	*Convertible = !conv;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntSetEPTPageConvertible( void *GuestHandle, DWORD EptIndex, QWORD Address,
                                                      BOOLEAN Convertible )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim || !pim->driver_.setEPTPageConvertible( EptIndex, Address, !Convertible ) )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntRegisterEPTHandler( void *GuestHandle, PFUNC_IntEPTViolationCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->eptViolationCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntUnregisterEPTHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->eptViolationCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntEnableMsrExit( void *GuestHandle, DWORD Msr, BOOLEAN *OldValue )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );
	bool              old = false;

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	bool ret = pim->eventManager_.enableMsrEvents( Msr, old );

	*OldValue = ( old ? 1 : 0 );

	return ( ret ? INT_STATUS_SUCCESS : INT_STATUS_UNSUCCESSFUL );
}

INTSTATUS IntrocoreManager::IntDisableMsrExit( void *GuestHandle, DWORD Msr, BOOLEAN *OldValue )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );
	bool              old = false;

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	bool ret = pim->eventManager_.disableMsrEvents( Msr, old );

	*OldValue = ( old ? 1 : 0 );

	return ( ret ? INT_STATUS_SUCCESS : INT_STATUS_UNSUCCESSFUL );
}

INTSTATUS IntrocoreManager::IntRegisterMSRHandler( void *GuestHandle, PFUNC_IntMSRViolationCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->msrViolationCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntUnregisterMSRHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->msrViolationCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::SpinLockInit( void **SpinLock, PCHAR /* Name */ )
{
	pthread_mutex_t *pmtx = static_cast<pthread_mutex_t *>( malloc( sizeof( pthread_mutex_t ) ) );

	if ( !pmtx ) {
		bdvmi::logger << bdvmi::ERROR << "Could not allocate memory for spin lock" << std::flush;
		return INT_STATUS_UNSUCCESSFUL;
	}

	*pmtx     = PTHREAD_MUTEX_INITIALIZER;
	*SpinLock = pmtx;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::SpinLockUnInit( void **SpinLock )
{
	pthread_mutex_destroy( static_cast<pthread_mutex_t *>( *SpinLock ) );
	free( *SpinLock );
	*SpinLock = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::SpinLockAcquire( void *SpinLock )
{
	int ret = pthread_mutex_lock( static_cast<pthread_mutex_t *>( SpinLock ) );

	if ( ret ) {
		bdvmi::logger << bdvmi::ERROR << "Error locking spin lock: " << strerror( ret ) << std::flush;
		return INT_STATUS_UNSUCCESSFUL;
	}

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::SpinLockRelease( void *SpinLock )
{
	int ret = pthread_mutex_unlock( static_cast<pthread_mutex_t *>( SpinLock ) );

	if ( ret ) {
		bdvmi::logger << bdvmi::ERROR << "Error unlocking spin lock: " << strerror( ret ) << std::flush;
		return INT_STATUS_UNSUCCESSFUL;
	}

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RwSpinLockInit( void **SpinLock, PCHAR /* Name */ )
{
	pthread_rwlock_t *prwl = static_cast<pthread_rwlock_t *>( malloc( sizeof( pthread_rwlock_t ) ) );

	if ( !prwl ) {
		bdvmi::logger << bdvmi::ERROR << "Could not allocate memory for r/w spin lock" << std::flush;
		return INT_STATUS_UNSUCCESSFUL;
	}

	*prwl     = PTHREAD_RWLOCK_INITIALIZER;
	*SpinLock = prwl;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RwSpinLockUnInit( void **SpinLock )
{
	pthread_rwlock_destroy( static_cast<pthread_rwlock_t *>( *SpinLock ) );
	free( *SpinLock );
	*SpinLock = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RwSpinLockAcquireShared( void *SpinLock )
{
	int ret = pthread_rwlock_rdlock( static_cast<pthread_rwlock_t *>( SpinLock ) );

	if ( ret ) {
		bdvmi::logger << bdvmi::ERROR << "Error read locking spin lock: " << strerror( ret ) << std::flush;
		return INT_STATUS_UNSUCCESSFUL;
	}

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RwSpinLockAcquireExclusive( void *SpinLock )
{
	int ret = pthread_rwlock_wrlock( static_cast<pthread_rwlock_t *>( SpinLock ) );

	if ( ret ) {
		bdvmi::logger << bdvmi::ERROR << "Error write locking spin lock: " << strerror( ret ) << std::flush;
		return INT_STATUS_UNSUCCESSFUL;
	}

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RwSpinLockReleaseShared( void *SpinLock )
{
	return RwSpinLockReleaseExclusive( SpinLock );
}

INTSTATUS IntrocoreManager::RwSpinLockReleaseExclusive( void *SpinLock )
{
	int ret = pthread_rwlock_unlock( static_cast<pthread_rwlock_t *>( SpinLock ) );

	if ( ret ) {
		bdvmi::logger << bdvmi::ERROR << "Error unlocking r/w spin lock: " << strerror( ret ) << std::flush;
		return INT_STATUS_UNSUCCESSFUL;
	}

	return INT_STATUS_SUCCESS;
}
//注册introcore事件回调函数
INTSTATUS IntrocoreManager::IntRegisterIntroCallHandler( void *GuestHandle, PFUNC_IntIntroCallCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.enableVMCALLEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->introCallCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntUnregisterIntroCallHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.disableVMCALLEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->introCallCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntRegisterVmxTimerHandler( void *GuestHandle, PFUNC_IntIntroTimerCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->timerCallback_ = Callback;
	pim->startTimer();

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntUnregisterVmxTimerHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->timerCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntRegisterXcrWriteHandler( void *GuestHandle, PFUNC_IntXcrWriteCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.enableXSETBVEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->xcrWriteCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::IntUnregisterXcrWriteHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.disableXSETBVEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->xcrWriteCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::runIntroCommand( const std::string &command )
{
	std::lock_guard<std::mutex> lock( introCommandMutex_ );

	std::regex rgx( "[\\r\\t\\n ]+" );

	std::sregex_token_iterator iter( command.begin(), command.end(), rgx, -1 ), end;

	std::vector<std::string> tokens( iter, end );

	if ( tokens.empty() ) // empty line?
		return INT_STATUS_SUCCESS;

	std::vector<char *> cStyleStrArray( tokens.size() );

	for ( size_t i = 0; i < tokens.size(); ++i )
		cStyleStrArray[i] = strdup( tokens[i].c_str() );

	bdvmi::logger << bdvmi::DEBUG << "Sending introcore command: " << command << std::flush;

	const INTSTATUS ret = iface_.DebugProcessCommand( this, 0, static_cast<DWORD>(tokens.size()), &cStyleStrArray[0] );

	if ( !INT_SUCCESS( ret ) )
	{
		bdvmi::logger << bdvmi::ERROR
		              << "Introcore command failed (0x" << std::hex << std::showbase << ret
		              << "): " << command
		              << std::flush;
	}

	for ( size_t i = 0; i < tokens.size(); ++i )
		free( cStyleStrArray[i] );

	return ret;
}

void IntrocoreManager::submitIntrocoreCommand( const std::string &command )
{
	(void)runIntroCommand( command );
}

void IntrocoreManager::syncEptOptRuntimeEnv()
{
	HvmiSettings::EptOptConfig cfg;
	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		cfg = settings_.eptOpt_;
	}

	applyEptOptRuntimeEnv( cfg );
}

void IntrocoreManager::applyHookLifecyclePolicies()
{
	if ( !introEnabled_ || guestNotRunning_ || !guestOSDetected_ )
		return;

	// Current lifecycle controls are Linux rootkit specific.
	if ( isGuestWindows() )
		return;

	HvmiSettings::EptOptConfig cfg;
	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		cfg = settings_.eptOpt_;
	}

	std::unordered_map<uint32_t, std::string> modeOverrides;
	std::unordered_map<uint32_t, std::string> lifecycleCommandOverrides;
	{
		std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
		modeOverrides = deferredVerifyFamilyModeOverrides_;
		lifecycleCommandOverrides = deferredVerifyFamilyLifecycleCommandOverrides_;
	}

	static const uint32_t kKnownFamilies[] = {
		eptOptFamilyInlineExec,
		eptOptFamilyStaticWriteAnchors,
		eptOptFamilyGenericWrite,
		eptOptFamilyGenericRead,
		eptOptFamilyInternalGuard,
		eptOptFamilyProcessExecMonitor,
		eptOptFamilyRuntimeWriteAnchors,
	};

	std::unordered_set<uint32_t> familiesToRecompute;
	for ( uint32_t family : kKnownFamilies )
		familiesToRecompute.insert( family );
	for ( const auto &policy : cfg.deferredVerifyFamilies )
		familiesToRecompute.insert( policy.id );
	for ( const auto &it : modeOverrides )
		familiesToRecompute.insert( it.first );
	for ( const auto &it : lifecycleCommandOverrides )
		familiesToRecompute.insert( it.first );
	{
		std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
		for ( const auto &itReg : hookLifecycleRegistrationModesByKey_ ) {
			if ( itReg.second.refs == 0U )
				continue;
			familiesToRecompute.insert( itReg.first.family );
		}
	}

	std::vector<uint32_t> families( familiesToRecompute.begin(), familiesToRecompute.end() );
	std::sort( families.begin(), families.end() );

	struct LifecycleApplyDecision {
		uint32_t          family{ eptOptFamilyUnknown };
		HookLifecycleMode mode{ HookLifecycleMode::DeferredVerify };
		bool              oneShotTriggered{ false };
	};
	struct LifecycleResyncDecision {
		IntrocoreManager::HookLifecycleRegistrationKey key{};
		uint32_t                                       oldWireMode{ 0 };
		uint32_t                                       newWireMode{ 0 };
		uint32_t                                       refs{ 0 };
	};
	std::vector<LifecycleApplyDecision> decisions;
	std::vector<LifecycleResyncDecision> resyncDecisions;
	std::unordered_map<uint32_t, uint32_t> resolvedWireModeByFamily;
	std::unordered_set<uint32_t> familiesWithWireModeChange;
	decisions.reserve( families.size() );
	resyncDecisions.reserve( 16 );

	{
		std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );

		for ( uint32_t family : families ) {
			const HookLifecycleMode resolved = resolveHookLifecycleModeForFamily( cfg, modeOverrides, family );
			const uint32_t resolvedWireMode = hookLifecycleModeToWireValue( resolved );
			uint32_t       previousWireMode = std::numeric_limits<uint32_t>::max();

			const auto itPrevious = hookLifecycleEffectiveModeByFamily_.find( family );
			if ( itPrevious != hookLifecycleEffectiveModeByFamily_.end() )
				previousWireMode =
				    hookLifecycleModeToWireValue( static_cast<HookLifecycleMode>( itPrevious->second ) );

			hookLifecycleEffectiveModeByFamily_[family] = static_cast<uint8_t>( resolved );
			resolvedWireModeByFamily[family] = resolvedWireMode;
			if ( previousWireMode != resolvedWireMode )
				familiesWithWireModeChange.insert( family );

			bool explicitMode = false;
			const auto *cfgPolicy = findDeferredVerifyFamilyPolicy( cfg, family );
			if ( cfgPolicy != nullptr && !cfgPolicy->mode.empty() )
				explicitMode = true;
			if ( modeOverrides.find( family ) != modeOverrides.end() )
				explicitMode = true;
			if ( cfgPolicy != nullptr && !cfgPolicy->lifecycleCommand.empty() )
				explicitMode = true;
			if ( lifecycleCommandOverrides.find( family ) != lifecycleCommandOverrides.end() )
				explicitMode = true;

			if ( explicitMode )
				hookLifecycleExplicitFamilies_.insert( family );
			else
				hookLifecycleExplicitFamilies_.erase( family );

			if ( resolved != HookLifecycleMode::OneShot ) {
				hookLifecycleOneShotTriggeredFamilies_.erase( family );

				const std::string prefix = std::to_string( family ) + ":";
				for ( auto itAnchor = hookLifecycleOneShotTriggeredAnchors_.begin();
				      itAnchor != hookLifecycleOneShotTriggeredAnchors_.end(); ) {
					if ( itAnchor->compare( 0, prefix.size(), prefix ) == 0 )
						itAnchor = hookLifecycleOneShotTriggeredAnchors_.erase( itAnchor );
					else
						++itAnchor;
				}
			}
			if ( explicitMode ) {
				const bool oneShotTriggered =
				    hookLifecycleOneShotTriggeredFamilies_.find( family ) !=
				    hookLifecycleOneShotTriggeredFamilies_.end();
				decisions.push_back( { family, resolved, oneShotTriggered } );
			}
		}

		if ( !familiesWithWireModeChange.empty() ) {
			for ( const auto &itReg : hookLifecycleRegistrationModesByKey_ ) {
				const auto &key = itReg.first;
				const auto &value = itReg.second;

				if ( value.refs == 0U )
					continue;

				if ( familiesWithWireModeChange.find( key.family ) == familiesWithWireModeChange.end() )
					continue;

				const auto itWire = resolvedWireModeByFamily.find( key.family );
				if ( itWire == resolvedWireModeByFamily.end() )
					continue;

				const uint32_t newWireMode = itWire->second;
				if ( value.effectiveMode == newWireMode )
					continue;

				resyncDecisions.push_back( { key, value.effectiveMode, newWireMode, value.refs } );
			}
		}
	}

	if ( !resyncDecisions.empty() ) {
		std::lock_guard<std::mutex> registrationLock( hookLifecycleRegistrationMutex_ );

		for ( const auto &decision : resyncDecisions ) {
			const uint16_t view = decision.key.view;
			const uint64_t gfn = decision.key.gfn;
			const uint32_t accessMask = decision.key.accessMask;
			const uint32_t family = decision.key.family;
			{
				std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
				const auto it = hookLifecycleRegistrationModesByKey_.find( decision.key );
				if ( it == hookLifecycleRegistrationModesByKey_.end() ||
				     it->second.refs != decision.refs ||
				     it->second.effectiveMode != decision.oldWireMode )
				{
					hookLifecycleResyncSkipped_.fetch_add( 1, std::memory_order_relaxed );
					continue;
				}
			}

			uint32_t unregisteredOld = 0U;
			bool     success = true;
			for ( ; unregisteredOld < decision.refs; ++unregisteredOld ) {
				if ( !eventManager_.unregisterEptHookPage( view, gfn, accessMask, family, decision.oldWireMode ) ) {
					success = false;
					break;
				}
			}

			if ( !success ) {
				bool rollbackOk = true;
				for ( uint32_t i = 0; i < unregisteredOld; ++i ) {
					if ( !eventManager_.registerEptHookPage( view, gfn, accessMask, family, decision.oldWireMode ) )
						rollbackOk = false;
				}

				hookLifecycleApplyErrors_.fetch_add( 1, std::memory_order_relaxed );
				hookLifecycleResyncErrors_.fetch_add( 1, std::memory_order_relaxed );
				bdvmi::logger << bdvmi::WARNING
				              << "BDINT [ept-opt] lifecycle mode resync failed at unregister-old: family="
				              << std::dec << family
				              << " view=" << view
				              << " gfn=" << std::hex << std::showbase << gfn
				              << std::dec
				              << " access=0x" << std::hex << std::showbase << accessMask << std::dec
				              << " refs=" << decision.refs
				              << " old_mode=" << decision.oldWireMode
				              << " new_mode=" << decision.newWireMode
				              << " rollback_ok=" << ( rollbackOk ? 1 : 0 )
				              << std::flush;
				continue;
			}

			uint32_t registeredNew = 0U;
			for ( ; registeredNew < decision.refs; ++registeredNew ) {
				if ( !eventManager_.registerEptHookPage( view, gfn, accessMask, family, decision.newWireMode ) ) {
					success = false;
					break;
				}
			}

			if ( !success ) {
				bool rollbackOk = true;
				for ( uint32_t i = 0; i < registeredNew; ++i ) {
					if ( !eventManager_.unregisterEptHookPage( view, gfn, accessMask, family, decision.newWireMode ) )
						rollbackOk = false;
				}
				for ( uint32_t i = 0; i < decision.refs; ++i ) {
					if ( !eventManager_.registerEptHookPage( view, gfn, accessMask, family, decision.oldWireMode ) )
						rollbackOk = false;
				}

				hookLifecycleApplyErrors_.fetch_add( 1, std::memory_order_relaxed );
				hookLifecycleResyncErrors_.fetch_add( 1, std::memory_order_relaxed );
				bdvmi::logger << bdvmi::WARNING
				              << "BDINT [ept-opt] lifecycle mode resync failed at register-new: family="
				              << std::dec << family
				              << " view=" << view
				              << " gfn=" << std::hex << std::showbase << gfn
				              << std::dec
				              << " access=0x" << std::hex << std::showbase << accessMask << std::dec
				              << " refs=" << decision.refs
				              << " old_mode=" << decision.oldWireMode
				              << " new_mode=" << decision.newWireMode
				              << " rollback_ok=" << ( rollbackOk ? 1 : 0 )
				              << std::flush;
				continue;
			}

			{
				std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
				const auto it = hookLifecycleRegistrationModesByKey_.find( decision.key );
				if ( it != hookLifecycleRegistrationModesByKey_.end() && it->second.refs != 0U &&
				     it->second.effectiveMode == decision.oldWireMode )
					it->second.effectiveMode = decision.newWireMode;
			}

			hookLifecycleApplyActions_.fetch_add( 1, std::memory_order_relaxed );
			hookLifecycleResyncActions_.fetch_add( 1, std::memory_order_relaxed );
			bdvmi::logger << bdvmi::INFO
			              << "BDINT [ept-opt] lifecycle mode resync: family=" << std::dec << family
			              << " view=" << view
			              << " gfn=" << std::hex << std::showbase << gfn
			              << std::dec
			              << " access=0x" << std::hex << std::showbase << accessMask << std::dec
			              << " refs=" << decision.refs
			              << " old_mode=" << decision.oldWireMode
			              << " new_mode=" << decision.newWireMode
			              << std::flush;
		}
	}

	for ( const auto &decision : decisions ) {
		const HookLifecycleCommands commands =
		    resolveHookLifecycleCommandsForFamily( cfg, lifecycleCommandOverrides, decision.family );
		const bool shouldEnable =
		    ( decision.mode != HookLifecycleMode::PeriodicOnly ) &&
		    ( decision.mode != HookLifecycleMode::OneShot || !decision.oneShotTriggered );

		std::string commandTemplate = shouldEnable ? commands.enable : commands.disable;
		std::string command = materializeLifecycleCommand( commandTemplate, std::string{} );
		if ( command.empty() ) {
			bdvmi::logger << bdvmi::DEBUG
			              << "BDINT [ept-opt] lifecycle apply: no hard command for family="
			              << std::dec << decision.family
			              << " mode=" << hookLifecycleModeToString( decision.mode )
			              << " one_shot_triggered=" << ( decision.oneShotTriggered ? 1 : 0 )
			              << " (semantic policy still active)"
			              << std::flush;
			continue;
		}

		const INTSTATUS st = runIntroCommand( command );
		if ( INT_SUCCESS( st ) )
			hookLifecycleApplyActions_.fetch_add( 1, std::memory_order_relaxed );
		else
			hookLifecycleApplyErrors_.fetch_add( 1, std::memory_order_relaxed );

		bdvmi::logger << bdvmi::INFO
		              << "BDINT [ept-opt] lifecycle apply: family=" << std::dec << decision.family
		              << " mode=" << hookLifecycleModeToString( decision.mode )
		              << " one_shot_triggered=" << ( decision.oneShotTriggered ? 1 : 0 )
		              << " cmd=\"" << command << "\""
		              << " status=0x" << std::hex << std::showbase << st
		              << std::dec << std::flush;
	}
}

void IntrocoreManager::handleHookLifecycleTrigger( uint32_t familyClass, uint16_t view, uint64_t gfn,
                                                   uint32_t accessClass, const std::string &anchorName )
{
	if ( familyClass == eptOptFamilyUnknown )
		return;

	HookLifecycleMode mode = defaultHookLifecycleModeForFamily( familyClass );
	bool              firstOneShotTrigger = false;
	bool              explicitMode = false;
	std::string       normalizedAnchor;

	{
		std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
		const auto it = hookLifecycleEffectiveModeByFamily_.find( familyClass );
		if ( it != hookLifecycleEffectiveModeByFamily_.end() ) {
			mode = static_cast<HookLifecycleMode>( it->second );
		}
		explicitMode = hookLifecycleExplicitFamilies_.find( familyClass ) != hookLifecycleExplicitFamilies_.end();

		if ( explicitMode && mode == HookLifecycleMode::OneShot ) {
			hookLifecycleOneShotTriggers_.fetch_add( 1, std::memory_order_relaxed );
			if ( ( familyClass == eptOptFamilyStaticWriteAnchors ||
			       familyClass == eptOptFamilyRuntimeWriteAnchors ) &&
			     isSafeDebuggerToken( anchorName ) ) {
				normalizedAnchor = anchorName;
				const std::string key = std::to_string( familyClass ) + ":" + normalizedAnchor;
				firstOneShotTrigger = hookLifecycleOneShotTriggeredAnchors_.insert( key ).second;
			} else {
				firstOneShotTrigger = hookLifecycleOneShotTriggeredFamilies_.insert( familyClass ).second;
			}
		}
	}

	if ( !explicitMode )
		return;

	if ( mode == HookLifecycleMode::PeriodicOnly ) {
		hookLifecyclePeriodicSuppressed_.fetch_add( 1, std::memory_order_relaxed );
		return;
	}

	if ( mode == HookLifecycleMode::Strict ) {
		hookLifecycleStrictSuppressed_.fetch_add( 1, std::memory_order_relaxed );
		return;
	}

	if ( mode != HookLifecycleMode::OneShot || !firstOneShotTrigger )
		return;

	if ( isGuestWindows() )
		return;

	HvmiSettings::EptOptConfig cfg;
	std::unordered_map<uint32_t, std::string> lifecycleCommandOverrides;
	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		cfg = settings_.eptOpt_;
	}
	{
		std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
		lifecycleCommandOverrides = deferredVerifyFamilyLifecycleCommandOverrides_;
	}

	const HookLifecycleCommands commands =
	    resolveHookLifecycleCommandsForFamily( cfg, lifecycleCommandOverrides, familyClass );

	std::string commandTemplate;
	if ( !normalizedAnchor.empty() && !commands.disableAnchor.empty() )
		commandTemplate = commands.disableAnchor;
	else
		commandTemplate = commands.disable;

	const bool anchorScopedDisable = !normalizedAnchor.empty() && commandTemplateUsesAnchor( commandTemplate );

	std::string command = materializeLifecycleCommand( commandTemplate, normalizedAnchor );
	if ( command.empty() && !normalizedAnchor.empty() )
		command = materializeLifecycleCommand( commands.disable, normalizedAnchor );
	if ( command.empty() ) {
		bdvmi::logger << bdvmi::DEBUG
		              << "BDINT [ept-opt] one-shot trigger: no hard disable command for family="
		              << std::dec << familyClass
		              << " anchor=\"" << ( normalizedAnchor.empty() ? "-" : normalizedAnchor ) << "\""
		              << " (semantic one-shot still active)"
		              << std::flush;
		return;
	}

	INTSTATUS st = runIntroCommand( command );
	if ( INT_SUCCESS( st ) && !anchorScopedDisable ) {
		std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
		hookLifecycleOneShotTriggeredFamilies_.insert( familyClass );
	}

	if ( !INT_SUCCESS( st ) &&
	     ( familyClass == eptOptFamilyStaticWriteAnchors ||
	       familyClass == eptOptFamilyRuntimeWriteAnchors ) &&
	     !normalizedAnchor.empty() ) {
		std::string fallbackCommand = materializeLifecycleCommand( commands.disable, std::string{} );
		if ( fallbackCommand.empty() )
			fallbackCommand = "!rk_bl_disable";

		const INTSTATUS fallbackStatus = runIntroCommand( fallbackCommand );
		if ( INT_SUCCESS( fallbackStatus ) ) {
			command = fallbackCommand;
			st = fallbackStatus;
			{
				std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
				hookLifecycleOneShotTriggeredFamilies_.insert( familyClass );
			}
		}
	}

	if ( INT_SUCCESS( st ) ) {
		hookLifecycleOneShotActions_.fetch_add( 1, std::memory_order_relaxed );
	} else {
		hookLifecycleApplyErrors_.fetch_add( 1, std::memory_order_relaxed );
	}

	bdvmi::logger << bdvmi::INFO
	              << "BDINT [ept-opt] one-shot trigger: family=" << std::dec << familyClass
	              << " view=" << std::dec << view
	              << " gfn=" << std::hex << std::showbase << gfn
	              << " access=0x" << std::hex << std::showbase << accessClass
	              << " anchor=\"" << ( normalizedAnchor.empty() ? "-" : normalizedAnchor ) << "\""
	              << " cmd=\"" << command << "\""
	              << " status=0x" << std::hex << std::showbase << st
	              << std::dec << std::flush;

	// Keep semantic compensation for the same page after one-shot disable.
	if ( gfn != 0 ) {
		const uint32_t reason = ( accessClass & kEptOptReasonAccessMask ) |
		                        ( ( familyClass & 0xFFU ) << kEptOptReasonFamilyShift );
		deferredVerify( view, gfn, reason, bdvmi::DeferredVerifyContext{} );
	}
}

void IntrocoreManager::pruneDeferredVerifyFamilyHintsLocked( uint64_t nowMs, uint64_t ttlMs, size_t cap )
{
	if ( deferredVerifyFamilyHintsByGfn_.empty() )
		return;

	const bool needGcByTime = nowMs >= deferredVerifyFamilyHintsNextGcMs_;
	const bool needGcBySize = deferredVerifyFamilyHintsByGfn_.size() > cap;
	if ( !needGcByTime && !needGcBySize )
		return;

	uint64_t removedExpired = 0;
	for ( auto it = deferredVerifyFamilyHintsByGfn_.begin(); it != deferredVerifyFamilyHintsByGfn_.end(); ) {
		const uint64_t seenMs = it->second.second;
		if ( nowMs < seenMs || nowMs - seenMs > ttlMs ) {
			++removedExpired;
			it = deferredVerifyFamilyHintsByGfn_.erase( it );
		} else
			++it;
	}
	if ( removedExpired != 0 )
		deferredVerifyHintPrunedExpired_.fetch_add( removedExpired, std::memory_order_relaxed );

	uint64_t removedCapacity = 0;
	if ( deferredVerifyFamilyHintsByGfn_.size() > cap ) {
		std::vector<std::pair<uint64_t, uint64_t>> byAge;
		byAge.reserve( deferredVerifyFamilyHintsByGfn_.size() );
		for ( const auto &it : deferredVerifyFamilyHintsByGfn_ )
			byAge.emplace_back( it.first, it.second.second );

		std::sort( byAge.begin(), byAge.end(),
		           []( const auto &a, const auto &b ) { return a.second < b.second; } );

		const size_t drop = byAge.size() - cap;
		for ( size_t i = 0; i < drop; ++i ) {
			deferredVerifyFamilyHintsByGfn_.erase( byAge[i].first );
			++removedCapacity;
		}
	}
	if ( removedCapacity != 0 )
		deferredVerifyHintPrunedCapacity_.fetch_add( removedCapacity, std::memory_order_relaxed );

	deferredVerifyFamilyHintsNextGcMs_ = nowMs + 1000;
}

void IntrocoreManager::seedDeferredVerifyFamilyHintLocked( uint16_t view, uint64_t gfn, uint32_t accessMask,
                                                           uint32_t family, uint64_t ts )
{
	if ( family == eptOptFamilyUnknown )
		return;

	deferredVerifyFamilyHintsByGfn_[deferredVerifyFamilyHintKey( view, gfn, accessMask )] =
	    std::make_pair( family, ts );
	deferredVerifyFamilyHintsByGfn_[deferredVerifyFamilyHintKey( view, gfn, 0 )] =
	    std::make_pair( family, ts );
	deferredVerifyFamilyHintsByGfn_[deferredVerifyFamilyHintKey( kEptOptAnyView, gfn, accessMask )] =
	    std::make_pair( family, ts );
	deferredVerifyFamilyHintsByGfn_[deferredVerifyFamilyHintKey( kEptOptAnyView, gfn, 0 )] =
	    std::make_pair( family, ts );
}

bool IntrocoreManager::lookupDeferredVerifyFamilyFromActiveRegistrations( uint16_t view, uint64_t gfn,
                                                                          uint32_t accessClass,
                                                                          uint32_t &family )
{
	family = eptOptFamilyUnknown;

	const uint32_t maskedAccess = accessClass & kEptOptReasonAccessMask;
	bool           found = false;
	bool           bestExactView = false;
	bool           bestExactAccess = false;
	uint32_t       bestWirePriority = std::numeric_limits<uint32_t>::max();
	uint32_t       bestFamily = std::numeric_limits<uint32_t>::max();

	std::lock_guard<std::mutex> registrationLock( hookLifecycleRegistrationMutex_ );
	std::lock_guard<std::mutex> lifecycleLock( hookLifecycleMutex_ );

	for ( const auto &itReg : hookLifecycleRegistrationModesByKey_ ) {
		const auto &key = itReg.first;
		const auto &value = itReg.second;

		if ( value.refs == 0U || key.family == eptOptFamilyUnknown || key.gfn != gfn )
			continue;
		if ( key.view != view && key.view != kEptOptAnyView )
			continue;
		if ( maskedAccess != 0U && ( key.accessMask & maskedAccess ) != maskedAccess )
			continue;

		const bool exactView = key.view == view;
		const bool exactAccess = maskedAccess != 0U && key.accessMask == maskedAccess;
		const uint32_t wirePriority = hookLifecycleWireModePriority( value.effectiveMode );

		if ( found ) {
			if ( exactView != bestExactView ) {
				if ( !exactView )
					continue;
			} else if ( exactAccess != bestExactAccess ) {
				if ( !exactAccess )
					continue;
			} else if ( wirePriority != bestWirePriority ) {
				if ( wirePriority > bestWirePriority )
					continue;
			} else if ( key.family >= bestFamily ) {
				continue;
			}
		}

		found = true;
		bestExactView = exactView;
		bestExactAccess = exactAccess;
		bestWirePriority = wirePriority;
		bestFamily = key.family;
		family = key.family;
	}

	return found;
}

bool IntrocoreManager::rebuildDeferredVerifyFamilyHintsFromRegistrations( bool clearExisting )
{
	struct HintEntry
	{
		uint32_t family{ eptOptFamilyUnknown };
		uint32_t wireMode{ std::numeric_limits<uint32_t>::max() };
	};

	std::unordered_map<uint64_t, HintEntry> selectedHints;

	{
		std::lock_guard<std::mutex> registrationLock( hookLifecycleRegistrationMutex_ );
		std::lock_guard<std::mutex> lifecycleLock( hookLifecycleMutex_ );

		for ( const auto &itReg : hookLifecycleRegistrationModesByKey_ ) {
			const auto &key = itReg.first;
			const auto &value = itReg.second;

			if ( value.refs == 0U || key.family == eptOptFamilyUnknown )
				continue;

			const auto considerHint = [&]( uint64_t hintKey ) {
				const auto itExisting = selectedHints.find( hintKey );
				const uint32_t wirePriority = hookLifecycleWireModePriority( value.effectiveMode );
				if ( itExisting != selectedHints.end() ) {
					const uint32_t existingPriority = hookLifecycleWireModePriority( itExisting->second.wireMode );
					if ( wirePriority > existingPriority )
						return;
					if ( wirePriority == existingPriority && key.family >= itExisting->second.family )
						return;
				}

				selectedHints[hintKey] = { key.family, value.effectiveMode };
			};

			considerHint( deferredVerifyFamilyHintKey( key.view, key.gfn, key.accessMask ) );
			considerHint( deferredVerifyFamilyHintKey( key.view, key.gfn, 0 ) );
			considerHint( deferredVerifyFamilyHintKey( kEptOptAnyView, key.gfn, key.accessMask ) );
			considerHint( deferredVerifyFamilyHintKey( kEptOptAnyView, key.gfn, 0 ) );
		}
	}

	HvmiSettings::EptOptConfig cfg;
	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		cfg = settings_.eptOpt_;
	}

	const uint64_t now = monotonicMsNow();
	const uint64_t hintTtlMs = std::max<uint64_t>( 5000U, static_cast<uint64_t>( cfg.slidingWindowMs ) * 4U );
	const size_t   hintCap = std::max<size_t>( 16384U, static_cast<size_t>( cfg.maxPages ) * 8U );

	std::lock_guard<std::mutex> policyLock( deferredVerifyPolicyMutex_ );

	if ( clearExisting ) {
		deferredVerifyFamilyHintsByGfn_.clear();
		deferredVerifyFamilyHintsNextGcMs_ = 0;
	}

	pruneDeferredVerifyFamilyHintsLocked( now, hintTtlMs, hintCap );

	for ( const auto &itHint : selectedHints ) {
		deferredVerifyFamilyHintsByGfn_[itHint.first] = std::make_pair( itHint.second.family, now );
	}

	pruneDeferredVerifyFamilyHintsLocked( now, hintTtlMs, hintCap );

	return !selectedHints.empty();
}

bool IntrocoreManager::queryDeferredVerifyFamilyHint( uint16_t view, uint64_t gfn, uint32_t accessClass,
                                                      uint32_t &family )
{
	family = eptOptFamilyUnknown;
	deferredVerifyHintLookups_.fetch_add( 1, std::memory_order_relaxed );

	HvmiSettings::EptOptConfig cfg;
	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		cfg = settings_.eptOpt_;
	}

	const uint64_t now = monotonicMsNow();
	const uint64_t hintTtlMs = std::max<uint64_t>( 5000U, static_cast<uint64_t>( cfg.slidingWindowMs ) * 4U );
	const size_t   hintCap = std::max<size_t>( 16384U, static_cast<size_t>( cfg.maxPages ) * 8U );
	const uint32_t maskedAccess = accessClass & kEptOptReasonAccessMask;

	{
		std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
		pruneDeferredVerifyFamilyHintsLocked( now, hintTtlMs, hintCap );

		auto itHint = deferredVerifyFamilyHintsByGfn_.find( deferredVerifyFamilyHintKey( view, gfn, maskedAccess ) );

		if ( itHint == deferredVerifyFamilyHintsByGfn_.end() && maskedAccess != 0U )
			itHint = deferredVerifyFamilyHintsByGfn_.find( deferredVerifyFamilyHintKey( view, gfn, 0 ) );

		if ( itHint == deferredVerifyFamilyHintsByGfn_.end() )
			itHint = deferredVerifyFamilyHintsByGfn_.find( deferredVerifyFamilyHintKey( kEptOptAnyView, gfn, maskedAccess ) );

		if ( itHint == deferredVerifyFamilyHintsByGfn_.end() && maskedAccess != 0U )
			itHint = deferredVerifyFamilyHintsByGfn_.find( deferredVerifyFamilyHintKey( kEptOptAnyView, gfn, 0 ) );

		if ( itHint != deferredVerifyFamilyHintsByGfn_.end() ) {
			const uint64_t hintSeen = itHint->second.second;
			if ( now >= hintSeen && now - hintSeen <= hintTtlMs ) {
				family = itHint->second.first;

				// Promote any-view hints to view-specific entries for faster and more stable follow-up lookups.
				if ( family != eptOptFamilyUnknown && view != kEptOptAnyView ) {
					deferredVerifyFamilyHintsByGfn_[deferredVerifyFamilyHintKey( view, gfn, maskedAccess )] =
					    std::make_pair( family, hintSeen );
					if ( maskedAccess != 0U ) {
						deferredVerifyFamilyHintsByGfn_[deferredVerifyFamilyHintKey( view, gfn, 0 )] =
						    std::make_pair( family, hintSeen );
					}
					deferredVerifyHintPromotions_.fetch_add( 1, std::memory_order_relaxed );
					pruneDeferredVerifyFamilyHintsLocked( now, hintTtlMs, hintCap );
				}

				if ( family != eptOptFamilyUnknown ) {
					deferredVerifyHintHits_.fetch_add( 1, std::memory_order_relaxed );
					return true;
				}
			} else {
				deferredVerifyFamilyHintsByGfn_.erase( itHint );
				deferredVerifyHintPrunedExpired_.fetch_add( 1, std::memory_order_relaxed );
			}
		}
	}

	uint32_t activeFamily = eptOptFamilyUnknown;
	if ( lookupDeferredVerifyFamilyFromActiveRegistrations( view, gfn, maskedAccess, activeFamily ) ) {
		const uint64_t refreshTs = monotonicMsNow();
		{
			std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
			pruneDeferredVerifyFamilyHintsLocked( refreshTs, hintTtlMs, hintCap );
			seedDeferredVerifyFamilyHintLocked( view, gfn, maskedAccess, activeFamily, refreshTs );
			pruneDeferredVerifyFamilyHintsLocked( refreshTs, hintTtlMs, hintCap );
		}

		family = activeFamily;
		deferredVerifyHintHits_.fetch_add( 1, std::memory_order_relaxed );
		return true;
	}

	deferredVerifyHintMisses_.fetch_add( 1, std::memory_order_relaxed );
	return false;
}

void IntrocoreManager::deferredVerify( uint16_t view, uint64_t gfn, uint32_t reason,
                                       const bdvmi::DeferredVerifyContext &context )
{
	if ( !introEnabled_ || guestNotRunning_ || !guestOSDetected_ )
		return;

	HvmiSettings::EptOptConfig cfg;
	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		cfg = settings_.eptOpt_;
	}

	if ( !cfg.deferredVerifyEnable )
		return;

	const uint64_t now = monotonicMsNow();
	const uint32_t accessClass = reason & kEptOptReasonAccessMask;
	uint32_t       familyClass = deferredVerifyReasonFamily( reason );
	const uint32_t sourceClass = deferredVerifyReasonSource( reason );
	const DeferredVerifyModeSelection modeSelection = deferredVerifyModeFromConfig( cfg, sourceClass );
	DeferredVerifyMode                mode = modeSelection.mode;
	HookLifecycleMode lifecycleMode = defaultHookLifecycleModeForFamily( familyClass );
	std::string       familyCommandOverride;
	std::string       familyCvCommandOverride;
	uint32_t          effectiveReason = reason;

	if ( ( familyClass == eptOptFamilyUnknown ) || ( familyClass == eptOptFamilyGenericWrite ) ||
	     ( familyClass == eptOptFamilyGenericRead ) ) {
		uint32_t hintedFamily = eptOptFamilyUnknown;
		if ( queryDeferredVerifyFamilyHint( view, gfn, accessClass, hintedFamily ) )
			familyClass = hintedFamily;
	}

	{
		std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );

		lifecycleMode = resolveHookLifecycleModeForFamily( cfg, deferredVerifyFamilyModeOverrides_, familyClass );

		effectiveReason = ( reason & ~kEptOptReasonFamilyMask ) |
		                  ( ( familyClass & 0xFFU ) << kEptOptReasonFamilyShift );

		const bool familyModeCanOverrideSource =
		    !modeSelection.explicitSourceOverride || lifecycleMode == HookLifecycleMode::Strict;

		const auto *cfgFamilyPolicy = findDeferredVerifyFamilyPolicy( cfg, familyClass );
		if ( cfgFamilyPolicy ) {
			if ( familyModeCanOverrideSource && !cfgFamilyPolicy->mode.empty() ) {
				DeferredVerifyMode parsed = DeferredVerifyMode::Deferred;
				if ( parseDeferredVerifyModeWord( cfgFamilyPolicy->mode, parsed ) )
					mode = parsed;
			}

			if ( !cfgFamilyPolicy->command.empty() )
				familyCommandOverride = cfgFamilyPolicy->command;

			if ( !cfgFamilyPolicy->crossViewCommand.empty() )
				familyCvCommandOverride = cfgFamilyPolicy->crossViewCommand;
		}

		const auto itMode = deferredVerifyFamilyModeOverrides_.find( familyClass );
		if ( familyModeCanOverrideSource && itMode != deferredVerifyFamilyModeOverrides_.end() ) {
			DeferredVerifyMode parsed = DeferredVerifyMode::Deferred;
			if ( parseDeferredVerifyModeWord( itMode->second, parsed ) )
				mode = parsed;
		}

		const auto itCmd = deferredVerifyFamilyCommandOverrides_.find( familyClass );
		if ( itCmd != deferredVerifyFamilyCommandOverrides_.end() )
			familyCommandOverride = itCmd->second;

		const auto itCvCmd = deferredVerifyFamilyCrossViewCommandOverrides_.find( familyClass );
		if ( itCvCmd != deferredVerifyFamilyCrossViewCommandOverrides_.end() )
			familyCvCommandOverride = itCvCmd->second;
	}
	bool           allowedByAccess = ( accessClass == 0 );

	if ( ( accessClass & 0x1U ) != 0U && cfg.deferredVerifyOnRead )
		allowedByAccess = true;
	if ( ( accessClass & 0x2U ) != 0U && cfg.deferredVerifyOnWrite )
		allowedByAccess = true;
	if ( ( accessClass & 0x4U ) != 0U && cfg.deferredVerifyOnExec )
		allowedByAccess = true;

	if ( mode != DeferredVerifyMode::Force && !allowedByAccess ) {
		deferredVerifyFiltered_.fetch_add( 1, std::memory_order_relaxed );
		return;
	}

	if ( mode == DeferredVerifyMode::Off ) {
		deferredVerifyFiltered_.fetch_add( 1, std::memory_order_relaxed );
		return;
	}

	if ( lifecycleMode == HookLifecycleMode::PeriodicOnly ) {
		deferredVerifyFiltered_.fetch_add( 1, std::memory_order_relaxed );
		hookLifecyclePeriodicSuppressed_.fetch_add( 1, std::memory_order_relaxed );
		return;
	}

	if ( lifecycleMode == HookLifecycleMode::Strict ) {
		deferredVerifyFiltered_.fetch_add( 1, std::memory_order_relaxed );
		hookLifecycleStrictSuppressed_.fetch_add( 1, std::memory_order_relaxed );
		return;
	}

	const uint64_t minIntervalMs = cfg.deferredVerifyMinIntervalMs;
	if ( mode != DeferredVerifyMode::Force && 0 != minIntervalMs ) {
		const uint64_t key = deferredVerifyPageKey( view, gfn, effectiveReason );
		bool           suppressed = false;

		{
			std::lock_guard<std::mutex> lock( deferredVerifyRateMutex_ );

			const auto it = deferredVerifyLastRunByPage_.find( key );
			if ( it != deferredVerifyLastRunByPage_.end() &&
			     now >= it->second &&
			     now - it->second < minIntervalMs ) {
				suppressed = true;
			} else {
				deferredVerifyLastRunByPage_[key] = now;
			}

			// Keep the rate map bounded; fallback to rebuild-on-demand if it grows unexpectedly.
			const size_t cap = std::max<size_t>( 16384U, static_cast<size_t>( cfg.maxPages ) * 4U );
			if ( deferredVerifyLastRunByPage_.size() > cap )
				deferredVerifyLastRunByPage_.clear();
		}

		if ( suppressed ) {
			deferredVerifySuppressed_.fetch_add( 1, std::memory_order_relaxed );
			return;
		}
	}

	deferredVerifyLastRunMs_.store( now, std::memory_order_relaxed );

	std::string primaryCommand = familyCommandOverride.empty()
	                                 ? selectSourceScopedCommand(
	                                       sourceClass, cfg.deferredVerifyCommandUnknown,
	                                       cfg.deferredVerifyCommandHotRead, cfg.deferredVerifyCommandHotWrite,
	                                       cfg.deferredVerifyCommandHotExec, std::string{} )
	                                 : familyCommandOverride;

	// If source-tag routing did not yield a command, fallback to access-specific or global command.
	if ( primaryCommand.empty() && ( accessClass & 0x4U ) != 0U && !cfg.deferredVerifyCommandExec.empty() )
		primaryCommand = cfg.deferredVerifyCommandExec;
	else if ( primaryCommand.empty() && ( accessClass & 0x2U ) != 0U && !cfg.deferredVerifyCommandWrite.empty() )
		primaryCommand = cfg.deferredVerifyCommandWrite;
	else if ( primaryCommand.empty() && ( accessClass & 0x1U ) != 0U && !cfg.deferredVerifyCommandRead.empty() )
		primaryCommand = cfg.deferredVerifyCommandRead;
	else if ( primaryCommand.empty() )
		primaryCommand = cfg.deferredVerifyCommand;

	if ( primaryCommand.empty() )
		primaryCommand = "!rk_bl_check";

	// Linux rootkit verification commands are not meaningful on Windows guests.
	if ( isGuestWindows() && 0 == primaryCommand.find( "!rk_", 0 ) )
		return;

	const bdvmi::DeferredVerifySample *representativeSample = nullptr;
	if ( context.last.valid )
		representativeSample = &context.last;
	else if ( context.first.valid )
		representativeSample = &context.first;

	std::string primaryCommandWithContext = primaryCommand;
	if ( representativeSample && primaryCommand == "!rk_bl_check" ) {
		std::ostringstream cmd;
		cmd << "!rk_bl_check_ctx " << std::dec << representativeSample->vcpu << " "
		    << std::hex << std::showbase << representativeSample->rip << " "
		    << std::hex << std::showbase << representativeSample->cr3;
		primaryCommandWithContext = cmd.str();
	}

	bdvmi::logger << bdvmi::DEBUG << "BDINT [ept-opt] deferred_verify dispatch"
	              << " view=" << std::dec << view << " gfn=" << std::hex << std::showbase << gfn
	              << " reason=" << std::hex << std::showbase << reason
	              << " effective_reason=" << std::hex << std::showbase << effectiveReason
	              << " access_class=" << std::hex << std::showbase << accessClass
	              << " family_class=" << std::hex << std::showbase << familyClass
	              << " source_class=" << deferredVerifyReasonSourceToString( sourceClass )
	              << " mode=" << deferredVerifyModeToString( mode )
	              << " lifecycle_mode=" << hookLifecycleModeToString( lifecycleMode )
	              << " ctx_samples=" << std::dec << context.samples;

	if ( context.first.valid )
		bdvmi::logger << " first_rip=" << std::hex << std::showbase << context.first.rip
		              << " first_cr3=" << std::hex << std::showbase << context.first.cr3
		              << " first_gva=" << std::hex << std::showbase << context.first.gva
		              << " first_cpu=" << std::dec << context.first.vcpu;

	if ( context.last.valid )
		bdvmi::logger << " last_rip=" << std::hex << std::showbase << context.last.rip
		              << " last_cr3=" << std::hex << std::showbase << context.last.cr3
		              << " last_gva=" << std::hex << std::showbase << context.last.gva
		              << " last_cpu=" << std::dec << context.last.vcpu;

	bdvmi::logger << " cmd=\"" << primaryCommandWithContext << "\"" << std::dec << std::flush;

	const INTSTATUS st = runIntroCommand( primaryCommandWithContext );
	if ( INT_SUCCESS( st ) )
		deferredVerifyIssued_.fetch_add( 1, std::memory_order_relaxed );

	bool runCrossView = ( mode == DeferredVerifyMode::Force ) || cfg.deferredVerifyRunCrossView ||
	                    ( ( accessClass & 0x1U ) != 0U && cfg.deferredVerifyCrossViewOnRead ) ||
	                    ( ( accessClass & 0x2U ) != 0U && cfg.deferredVerifyCrossViewOnWrite ) ||
	                    ( ( accessClass & 0x4U ) != 0U && cfg.deferredVerifyCrossViewOnExec );

	if ( !runCrossView )
		return;

	std::string cvCommand = familyCvCommandOverride.empty()
	                            ? selectSourceScopedCommand(
	                                  sourceClass, cfg.deferredVerifyCrossViewCommandUnknown,
	                                  cfg.deferredVerifyCrossViewCommandHotRead,
	                                  cfg.deferredVerifyCrossViewCommandHotWrite,
	                                  cfg.deferredVerifyCrossViewCommandHotExec,
	                                  cfg.deferredVerifyCrossViewCommand )
	                            : familyCvCommandOverride;
	if ( cvCommand.empty() )
		cvCommand = "!rk_cv_run";

	if ( isGuestWindows() && 0 == cvCommand.find( "!rk_", 0 ) )
		return;

	(void)runIntroCommand( cvCommand );
}

void IntrocoreManager::BugCheck()
{
#ifdef _DEBUG
	using namespace std;

	string fname   = string( "/tmp/bugcheck" ) + to_string( getpid() );
	string inPipe  = fname + ".fifo.in";
	string outPipe = fname + ".fifo.out";

	if ( mkfifo( inPipe.c_str(), S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP ) ) {
		bdvmi::logger << bdvmi::ERROR << "Could not create bugcheck input pipe! Aborting" << std::flush;
		abort();
	}

	string line;

	for ( ;; ) {
		ifstream in( inPipe.c_str() );

		if ( !in )
			break;

		while ( getline( in, line ) ) {
			if ( line == "!go" ) {
				bdvmi::logger << bdvmi::DEBUG << "Exiting BugCheck()" << std::flush;
				remove( inPipe.c_str() );
				abort(); // we're done
			}

			struct stat sb;

			if ( stat( outPipe.c_str(), &sb ) == -1 )
				bdvmi::logger << bdvmi::ERROR
				              << "Can't find bugcheck output pipe! Output will be log-only."
				              << std::flush;
			else {
				if ( ( sb.st_mode & S_IFMT ) == S_IFIFO )
					debugOut_ = make_unique<ofstream>( outPipe.c_str() );
				else
					bdvmi::logger << bdvmi::ERROR
					              << "Can't use bugcheck output pipe! Output will be log-only."
					              << std::flush;
			}

			g_guestHandle->runIntroCommand( line );

			debugOut_.reset();
		}
	}

	remove( inPipe.c_str() );
#endif // _DEBUG

	abort();
}

INTSTATUS IntrocoreManager::ReserveVaSpaceWithPt( void * /* GuestHandle */, void **FirstPageBase, DWORD *PagesCount,
                                                  void **PtBase )
{
	/* Tell the introengine we can't give it access to the page tables */
	*FirstPageBase = nullptr;
	*PagesCount    = 0;
	*PtBase        = nullptr;

	return INT_STATUS_SUCCESS;
}
//事件通告 处理和通知内省引擎发生的特定事件。该函数接受事件的详细信息，并根据事件类型执行相应的处理逻辑。
//接收四个参数，一个通信使用的不透明指针，在glue.c中全局定义
//一个事件类型枚举，一个事件缓冲区以及缓冲区大小
INTSTATUS IntrocoreManager::IntIntroEventNotify( void *GuestHandle, DWORD EventClass, void *Parameters,
                                                 SIZE_T /* EventSize */ )
{
	//static_cast 是一种安全的显式类型转换，用于在已知类型之间进行转换
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	HvmiEventHandler::Action action      = HvmiEventHandler::ACT_ALLOW;
	PrimaryAction            actionTaken = PA_LOG;
	std::string              eventUUID   = pim->generateEventUUID( static_cast<INTRO_EVENT_TYPE>( EventClass ) );
	PEVENT_EPT_VIOLATION     dummy       = static_cast<PEVENT_EPT_VIOLATION>( Parameters );
	bool                     beta        = dummy->Header.Flags & ALERT_FLAG_BETA;
	bool                     feedback    = dummy->Header.Flags & ALERT_FLAG_FEEDBACK_ONLY;
	HvmiSettings             localSettings;

	{
		std::lock_guard<std::mutex> guard( pim->settings_.mutex_ );
		localSettings = pim->settings_;
	}

	pim->saveLastEvent( static_cast<INTRO_EVENT_TYPE>( EventClass ), Parameters, eventUUID );
//根据传入的事件类型进行处理
	switch ( EventClass ) {

		case introEventEptViolation: {
			PEVENT_EPT_VIOLATION Info = static_cast<PEVENT_EPT_VIOLATION>( Parameters );

			std::string processPath = utf16ToUtf8( Info->Header.CurrentProcess.Path );

			pim->lastEventProcessId_ = Info->Header.CurrentProcess.Context;

			std::string name;

			switch ( Info->Victim.Type ) {
				case introObjectTypeDriverObject:
				case introObjectTypeFastIoDispatch:
					name = utf16ToUtf8( Info->Victim.DriverObject.Name );
					break;
				default:
					if ( Info->Victim.Module.Valid )
						name = utf16ToUtf8( Info->Victim.Module.Name );
					break;
			}

			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );
			std::string returnName     = utf16ToUtf8( Info->Originator.ReturnModule.Name );

			pim->processVerdict( Info, action, actionTaken );

			// Feed a best-effort (view,gfn,access)->family hint table used by deferred-verify routing when
			// libbdvmi doesn't provide a concrete family id yet.
			{
				const uint64_t gfn = Info->PhysicalPage >> 12;
				const uint32_t fam = classifyEptViolationFamily( *Info );
				const uint32_t accessClass = static_cast<uint32_t>( Info->Violation ) & kEptOptReasonAccessMask;
					uint16_t view = currentEptViolationViewTls();
					if ( view == kEptOptAnyView )
						view = static_cast<uint16_t>(
						    pim->currentEptViolationView_.load( std::memory_order_relaxed ) & 0xFFFFU );
				const uint64_t ts = monotonicMsNow();
				const uint64_t hintTtlMs = std::max<uint64_t>(
				    5000U, static_cast<uint64_t>( localSettings.eptOpt_.slidingWindowMs ) * 4U );
				const size_t cap = std::max<size_t>(
				    16384U, static_cast<size_t>( localSettings.eptOpt_.maxPages ) * 8U );

				std::lock_guard<std::mutex> lock( pim->deferredVerifyPolicyMutex_ );
				pim->pruneDeferredVerifyFamilyHintsLocked( ts, hintTtlMs, cap );
				pim->seedDeferredVerifyFamilyHintLocked( view, gfn, accessClass, fam, ts );
				pim->pruneDeferredVerifyFamilyHintsLocked( ts, hintTtlMs, cap );
			}

			const uint64_t triggerGfn = Info->PhysicalPage >> 12;
			const uint32_t triggerFamily = classifyEptViolationFamily( *Info );
			const uint32_t triggerAccess = static_cast<uint32_t>( Info->Violation ) & kEptOptReasonAccessMask;
				uint16_t triggerView = currentEptViolationViewTls();
				if ( triggerView == kEptOptAnyView )
					triggerView = static_cast<uint16_t>(
					    pim->currentEptViolationView_.load( std::memory_order_relaxed ) & 0xFFFFU );
				pim->handleHookLifecycleTrigger( triggerFamily, triggerView, triggerGfn, triggerAccess );

			INTRO_PROCESS *process =
			    ( ( Info->Header.Flags & ALERT_FLAG_NOT_RING0 ) ? &Info->Header.CurrentProcess : nullptr );

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [EPT violation]: violation = %s, action = %s,"
			    " reason = %s, type = %s, virt = 0x%llx, phys = 0x%llx,"
			    " page = 0x%llx, off = %u, cpu = %u, flags = %llu, name = '%s',"
			    " originatorName = '%s', returnName = '%s', imageName = '%s',"
			    " actionTaken = %s, pid = %u, cr3 = 0x%llx, event_uuid = %s, beta = %u,"
			    " feedback_only = %u, current_process_cmdline = '%s', MITRE ID = T%u",
			    violationToString( Info->Violation ).c_str(), introActionToString( Info->Header.Action ),
			    reasonToString( Info->Header.Reason ), typeToString( Info->Victim.Type ),
			    Info->HookStartVirtual, Info->HookStartPhysical, Info->VirtualPage, Info->Offset,
			    Info->Header.CpuContext.Cpu, Info->Header.Flags, name.c_str(), originatorName.c_str(),
			    returnName.c_str(), Info->Header.CurrentProcess.ImageName, actionToString( actionTaken ),
			    Info->Header.CurrentProcess.Pid, Info->Header.CurrentProcess.Cr3, eventUUID.c_str(), beta,
			    feedback, process ? process->CmdLine : "N/A", Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			break;
		}

		case introEventInjectionViolation: {
			PEVENT_MEMCOPY_VIOLATION Info = ( PEVENT_MEMCOPY_VIOLATION )Parameters;

			pim->lastEventProcessId_ = Info->Victim.Process.Context;

			pim->processVerdict( Info, action, actionTaken );

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [injection violation]: action = %s, actionTaken = %s, reason = %s"
			    " virt src = 0x%llx, virt dst = 0x%llx, proc src = %llu, proc dst = %llu,"
			    " size = %u, cpu = %u, flags = %llu, src name = %s, dst name = %s,"
			    " src pid = %u, dst pid = %u, event_uuid = %s, beta = %u, feedback_only = %u,"
			    " originator_process_cmdline = '%s', victim_process_cmdline = '%s', MITRE ID = T%u",
			    introActionToString( Info->Header.Action ), actionToString( actionTaken ),
			    reasonToString( Info->Header.Reason ), Info->SourceVirtualAddress,
			    Info->DestinationVirtualAddress, Info->Originator.Process.Cr3, Info->Victim.Process.Cr3,
			    Info->CopySize, Info->Header.CpuContext.Cpu, Info->Header.Flags,
			    Info->Originator.Process.ImageName, Info->Victim.Process.ImageName,
			    Info->Originator.Process.Pid, Info->Victim.Process.Pid, eventUUID.c_str(), beta, feedback,
			    Info->Originator.Process.CmdLine, Info->Victim.Process.CmdLine, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			break;
		}

		case introEventTranslationViolation: {
			PEVENT_TRANSLATION_VIOLATION Info = ( PEVENT_TRANSLATION_VIOLATION )Parameters;

			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );
			std::string returnName     = utf16ToUtf8( Info->Originator.ReturnModule.Name );

			pim->processVerdict( Info, action, actionTaken );

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [translation violation]: action = %s, actionTaken = %s, reason = %s,"
			    " virt = 0x%llx, old phys = 0x%llx, new phys = 0x%llx, flags = %llu, originatorName = "
			    "'%s', returnName = '%s', imageName = '%s', pid = %u, eventUUID = %s, beta = %u,"
			    " feedback_only = %u, current_process_cmdline = '%s', MITRE ID = T%u",
			    introActionToString( Info->Header.Action ), actionToString( actionTaken ),
			    reasonToString( Info->Header.Reason ), Info->Victim.VirtualAddress,
			    Info->WriteInfo.OldValue[0], Info->WriteInfo.NewValue[0], Info->Header.Flags,
			    originatorName.c_str(), returnName.c_str(), Info->Header.CurrentProcess.ImageName,
			    Info->Header.CurrentProcess.Pid, eventUUID.c_str(), beta, feedback,
			    Info->Header.CurrentProcess.CmdLine, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			break;
		}

		case introEventMsrViolation: {
			PEVENT_MSR_VIOLATION Info = ( PEVENT_MSR_VIOLATION )Parameters;

			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );
			std::string returnName     = utf16ToUtf8( Info->Originator.ReturnModule.Name );

			pim->processVerdict( Info, action, actionTaken );

			INTRO_PROCESS *process =
			    ( ( Info->Header.Flags & ALERT_FLAG_NOT_RING0 ) ? &Info->Header.CurrentProcess : nullptr );

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [MSR violation]: action = %s, msr = %x, old = 0x%llx, new = 0x%llx,"
			    " rip = 0x%llx, cpu = %u, flags = %llu, originatorName = '%s', returnName = '%s',"
			    " imageName = '%s', pid = %u, eventUUID = %s, actionTaken = %s, reason = %s,"
			    " beta = %u, feedback_only = %u, current_process_cmdline = '%s', MITRE ID = T%u",
			    introActionToString( Info->Header.Action ), Info->Victim.Msr, Info->WriteInfo.OldValue[0],
			    Info->WriteInfo.NewValue[0], Info->Header.CpuContext.Rip, Info->Header.CpuContext.Cpu,
			    Info->Header.Flags, originatorName.c_str(), returnName.c_str(),
			    Info->Header.CurrentProcess.ImageName, Info->Header.CurrentProcess.Pid, eventUUID.c_str(),
			    actionToString( actionTaken ), reasonToString( Info->Header.Reason ), beta, feedback,
			    process ? process->CmdLine : "N/A", Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			pim->lastEvent_.actionTaken = actionTaken;
			break;
		}

		case introEventIntegrityViolation: {
			PEVENT_INTEGRITY_VIOLATION Info = ( PEVENT_INTEGRITY_VIOLATION )Parameters;

			std::string name;
			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );

			switch ( Info->Victim.Type ) {
				case introObjectTypeDriverObject:
				case introObjectTypeFastIoDispatch:
					name = utf16ToUtf8( Info->Victim.DriverObject.Name );
					break;
				default:
					name = utf16ToUtf8( Info->Victim.Name );
					break;
			}

			pim->processVerdict( Info, action, actionTaken );

			char *buf = nullptr;

			int err =
			    asprintf( &buf,
			              "BDINT [integrity violation]: action = %s, type = %s, cpu = %u,"
			              " virt = 0x%llx, size = %u, flags = %llu, name = '%s', pid = %u,"
			              " eventUUID = %s, actionTaken = %s, reason = %s, originatorName = '%s',"
			              " imageName = '%s', beta = %u, feedback_only = %u,"
			              " current_process_cmdline = '%s', MITRE ID = T%u",
			              introActionToString( Info->Header.Action ), typeToString( Info->Victim.Type ),
			              Info->Header.CpuContext.Cpu, Info->VirtualAddress, Info->Size, Info->Header.Flags,
			              name.c_str(), Info->Header.CurrentProcess.Pid, eventUUID.c_str(),
			              actionToString( actionTaken ), reasonToString( Info->Header.Reason ),
			              originatorName.c_str(), Info->Header.CurrentProcess.ImageName, beta, feedback,
			              Info->Header.CurrentProcess.CmdLine, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			break;
		}

		case introEventCrViolation: {
			PEVENT_CR_VIOLATION Info = ( PEVENT_CR_VIOLATION )Parameters;

			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );
			std::string returnName     = utf16ToUtf8( Info->Originator.ReturnModule.Name );

			pim->processVerdict( Info, action, actionTaken );

			INTRO_PROCESS *process =
			    ( ( Info->Header.Flags & ALERT_FLAG_NOT_RING0 ) ? &Info->Header.CurrentProcess : nullptr );

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [CR violation]: action = %s, actionTaken = %s, reason = %s, cr = %u,"
			    " old = 0x%llx, new = 0x%llx, rip = 0x%llx, cpu = %u, flags = %llu,"
			    " originatorName = '%s', returnName = '%s', imageName = '%s', pid = %u,"
			    " event_uuid = %s, beta = %u, feedback_only = %u, current_process_cmdline = '%s',"
			    " MITRE ID = T%u",
			    introActionToString( Info->Header.Action ), actionToString( actionTaken ),
			    reasonToString( Info->Header.Reason ), Info->Victim.Cr, Info->WriteInfo.OldValue[0],
			    Info->WriteInfo.NewValue[0], Info->Header.CpuContext.Rip, Info->Header.CpuContext.Cpu,
			    Info->Header.Flags, originatorName.c_str(), returnName.c_str(),
			    Info->Header.CurrentProcess.ImageName, Info->Header.CurrentProcess.Pid, eventUUID.c_str(),
			    beta, feedback, process ? process->CmdLine : "N/A", Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			pim->lastEvent_.actionTaken = actionTaken;
			break;
		}

		case introEventXcrViolation: {
			PEVENT_XCR_VIOLATION Info = ( PEVENT_XCR_VIOLATION )Parameters;

			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );
			std::string returnName     = utf16ToUtf8( Info->Originator.ReturnModule.Name );

			pim->processVerdict( Info, action, actionTaken );

			INTRO_PROCESS *process =
			    ( ( Info->Header.Flags & ALERT_FLAG_NOT_RING0 ) ? &Info->Header.CurrentProcess : nullptr );

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [XCR violation]: action = %s, actionTaken = %s, reason = %s, xcr = %u,"
			    " old = 0x%llx, new = 0x%llx, rip = 0x%llx, cpu = %u, flags = %llu,"
			    " originatorName = '%s', returnName = '%s', imageName = '%s', pid = %u,"
			    " eventUUID = %s, beta =%u, feedback_only = %u, current_process_cmdline = '%s',"
			    " MITRE ID = T%u",
			    introActionToString( Info->Header.Action ), actionToString( actionTaken ),
			    reasonToString( Info->Header.Reason ), Info->Victim.Xcr, Info->WriteInfo.OldValue[0],
			    Info->WriteInfo.NewValue[0], Info->Header.CpuContext.Rip, Info->Header.CpuContext.Cpu,
			    Info->Header.Flags, originatorName.c_str(), returnName.c_str(),
			    Info->Header.CurrentProcess.ImageName, Info->Header.CurrentProcess.Pid, eventUUID.c_str(),
			    beta, feedback, process ? process->CmdLine : "N/A", Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			pim->lastEvent_.actionTaken = actionTaken;
			break;
		}

		case introEventDtrViolation: {
			PEVENT_DTR_VIOLATION Info = ( PEVENT_DTR_VIOLATION )Parameters;

			pim->processVerdict( Info, action, actionTaken );

			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );
			std::string returnName     = utf16ToUtf8( Info->Originator.ReturnModule.Name );

			char *buf = nullptr;

			int err = asprintf( &buf,
			                    "BDINT [DTR violation]: action = %s, actionTaken = %s, reason = %s,"
			                    " type = %s, imageName = '%s', originatorName = '%s', returnName = '%s',"
			                    " beta = %u, feedback_only = %u, MITRE ID = T%u",
			                    introActionToString( Info->Header.Action ), actionToString( actionTaken ),
			                    reasonToString( Info->Header.Reason ), typeToString( Info->Victim.Type ),
			                    Info->Header.CurrentProcess.ImageName, originatorName.c_str(),
			                    returnName.c_str(), beta, feedback, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			pim->lastEvent_.actionTaken = actionTaken;
			break;
		}

		case introEventProcessCreationViolation: {
			PEVENT_PROCESS_CREATION_VIOLATION Info       = ( PEVENT_PROCESS_CREATION_VIOLATION )Parameters;
			std::string                       originUUID = computeEventUUID( Info->Originator );

			pim->lastEventProcessId_ = Info->Victim.Context;

			pim->processVerdict( Info, action, actionTaken );

			char *buf = nullptr;

			int err =
			    asprintf( &buf,
			              "BDINT [process creation violation]: action = %s, actionTaken = %s,"
			              " reason = %s, imageName = '%s', originatorName = '%s',"
			              " beta = %u, feedback_only = %u, MITRE ID = T%u",
			              introActionToString( Info->Header.Action ), actionToString( actionTaken ),
			              reasonToString( Info->Header.Reason ), Info->Header.CurrentProcess.ImageName,
			              Info->Originator.ImageName, beta, feedback, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			pim->lastEvent_.actionTaken = actionTaken;
			break;
		}

		case introEventProcessEvent: {
			PEVENT_PROCESS_EVENT Info = ( PEVENT_PROCESS_EVENT )Parameters;

			std::string procUUID   = computeEventUUID( Info->Child );
			std::string parentUUID = computeEventUUID( Info->Parent );

			if ( localSettings.logUnprotectedProcesses_ || Info->Protected ) {
				char *buf = nullptr;

				int err = asprintf(
				    &buf,
				    "BDINT [process event]: created = %u, protected = %u, crashed = %u,"
				    " image name = %s, parent image name = %s, pid = %u, parent pid = %u, cr3 ="
				    " 0x%llx, parent cr3 = 0x%llx, uuid = %s, origin_uuid = %s, cmdline = '%s'",
				    Info->Created, Info->Protected, Info->Crashed, Info->Child.ImageName,
				    Info->Parent.ImageName, Info->Child.Pid, Info->Parent.Pid, Info->Child.Cr3,
				    Info->Parent.Cr3, procUUID.c_str(), parentUUID.c_str(), Info->Child.CmdLine );

				if ( err > 0 && buf ) {
					std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

					bdvmi::logger << bdvmi::WARNING << buf << std::flush;
				}
			}
			break;
		}

		case introEventAgentEvent: {
			PEVENT_AGENT_EVENT Info = ( PEVENT_AGENT_EVENT )Parameters;

			switch ( Info->AgentTag ) {
				case IG_AGENT_TAG_REMEDIATION_TOOL:
				case IG_AGENT_TAG_REMEDIATION_TOOL_LINUX:
					break;
				case IG_AGENT_TAG_LOG_GATHER_TOOL:
					pim->processLogAgentEvent( Info );
					break;
				case IG_AGENT_TAG_CUSTOM_TOOL:
					pim->processCustomAgentEvent( Info );
					break;
				case IG_AGENT_TAG_AGENT_KILLER_TOOL:
					pim->processAgentKillerEvent( Info );
					break;
				default:
					// log an error?
					break;
			}

			break;
		}

		case introEventModuleEvent: {
			PEVENT_MODULE_EVENT Info = ( PEVENT_MODULE_EVENT )Parameters;

			std::string moduleName = utf16ToUtf8( Info->Module.Name );
			std::string originUUID = computeEventUUID( Info->CurrentProcess );
			std::string moduleUUID = computeEventUUID( Info->Module );

			if ( Info->Loaded && !pim->violationAgentsPending_ && Info->Protected )
				pim->lastEvent_.processUUID = moduleUUID;

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [module event]: loaded = %u, protected = %u, module name = %s,"
			    " base = 0x%llx, size = %u, timestamp = %u, image name = %s, pid = %u, cr3 = 0x%llx,"
			    " uuid = %s, origin_uuid = %s",
			    Info->Loaded, Info->Protected, moduleName.c_str(), Info->Module.Base, Info->Module.Size,
			    Info->Module.TimeDateStamp, Info->CurrentProcess.ImageName, Info->CurrentProcess.Pid,
			    Info->CurrentProcess.Cr3, moduleUUID.c_str(), originUUID.c_str() );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}
			break;
		}

		case introEventCrashEvent: {
			PEVENT_CRASH_EVENT Info = ( PEVENT_CRASH_EVENT )Parameters;
			char *             buf  = nullptr;

			int err = asprintf( &buf,
			                    "BDINT [OS crash]: reason = %llu, param1 = %llu,"
			                    " param2 = %llu, param3 = %llu, param4 = %llu,"
			                    " image name = %s, pid = %u, cr3 = 0x%llx,"
			                    " current_process_cmdline = '%s'",
			                    Info->Reason, Info->Param1, Info->Param2, Info->Param3, Info->Param4,
			                    Info->CurrentProcess.ImageName, Info->CurrentProcess.Pid,
			                    Info->CurrentProcess.Cr3, Info->CurrentProcess.CmdLine );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}
			break;
		}

		case introEventExceptionEvent: {
			PEVENT_EXCEPTION_EVENT Info = ( PEVENT_EXCEPTION_EVENT )Parameters;
			char *                 buf  = nullptr;

			int err = asprintf( &buf,
			                    "BDINT [process exception]: exception code = 0x%llx,"
			                    " rip = 0x%llx, continuable = %u, process name = %s, pid = %u,"
			                    " cr3 = 0x%llx, cmdline = '%s'",
			                    Info->ExceptionCode, Info->Rip, Info->Continuable,
			                    Info->CurrentProcess.ImageName, Info->CurrentProcess.Pid,
			                    Info->CurrentProcess.Cr3, Info->CurrentProcess.CmdLine );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}
			break;
		}

		case introEventConnectionEvent: {
			PEVENT_CONNECTION_EVENT Info = ( PEVENT_CONNECTION_EVENT )Parameters;
			std::string             localAddress, remoteAddress;
			std::string             processPath = "N/A";

			if ( Info->Owner.Valid )
				processPath = utf16ToUtf8( Info->Owner.Path );

			extractAddresses( *Info, localAddress, remoteAddress );

			char *buf = nullptr;

			int err = asprintf( &buf,
			                    "BDINT [connection]: family = %s, state = %s,"
			                    " local_address = %s, remote_address = %s,"
			                    " local_port = %u, remote_port = %u, process = %s, pid = %u",
			                    afFamilyToString( Info->Family ), netStateToString( Info->State ),
			                    localAddress.c_str(), remoteAddress.c_str(), Info->LocalPort,
			                    Info->RemotePort, processPath.c_str(), Info->Owner.Pid );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}
			break;
		}

		case introEventModuleLoadViolation: {
			PEVENT_MODULE_LOAD_VIOLATION Info       = ( PEVENT_MODULE_LOAD_VIOLATION )Parameters;
			std::string                  originUUID = computeEventUUID( Info->Header.CurrentProcess );

			pim->lastEventProcessId_ = Info->Victim.Context;

			pim->processVerdict( Info, action, actionTaken );

			std::string originatorName = utf16ToUtf8( Info->Originator.Module.Name );

			char *buf = nullptr;

			int err =
			    asprintf( &buf,
			              "BDINT [module load violation]: action = %s, actionTaken = %s,"
			              " reason = %s, imageName = '%s', originatorName = '%s', beta = %u,"
			              " feedback_only = %u, MITRE ID = T%u",
			              introActionToString( Info->Header.Action ), actionToString( actionTaken ),
			              reasonToString( Info->Header.Reason ), Info->Header.CurrentProcess.ImageName,
			              originatorName.c_str(), beta, feedback, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			pim->lastEvent_.actionTaken = actionTaken;
			break;
		}

		case introEventEnginesDetectionViolation: {
			PEVENT_ENGINES_DETECTION_VIOLATION Info = ( PEVENT_ENGINES_DETECTION_VIOLATION )Parameters;

			const char *type = nullptr;

			if ( Info->Type == introEngineNotificationCodeExecution ) {
				type                     = "code execution violation";
				pim->lastEventProcessId_ = Info->ExecViolation.Process.Context;
			} else if ( Info->Type == introEngineNotificationCmdLine ) {
				type                     = "command line violation";
				pim->lastEventProcessId_ = Info->CmdLineViolation.Victim.Context;
			} else {
				bdvmi::logger << bdvmi::ERROR << "unsupported engines detection violation event"
				              << std::flush;
				break;
			}

			std::string originUUID = computeEventUUID( Info->Header.CurrentProcess );

			actionTaken = PA_LOG;

			char *buf = nullptr;

			int err = asprintf( &buf,
			                    "BDINT [%s]: action = %s, actionTaken = %s,"
			                    " reason = %s, imageName = '%s', originatorName = '%s', beta = %u,"
			                    " feedback_only = %u, detectionName = '%s', MITRE ID = T%u",
			                    ( type ? type : "unknown" ), introActionToString( Info->Header.Action ),
			                    actionToString( actionTaken ), reasonToString( Info->Header.Reason ),
			                    Info->Header.CurrentProcess.ImageName,
			                    Info->CmdLineViolation.Originator.ImageName, beta, feedback,
			                    Info->DetectionName, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );

				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			pim->lastEvent_.actionTaken = actionTaken;
			break;
		}

		case introEventRootkitViolation: {
			PEVENT_ROOTKIT_VIOLATION Info = ( PEVENT_ROOTKIT_VIOLATION )Parameters;

			// 目前先不做复杂 verdict，直接视为 log-only
			action      = HvmiEventHandler::ACT_ALLOW;
			actionTaken = PA_LOG;

			// 记一下“最近事件的进程”，方便将来做关联（先用 Header.CurrentProcess）
			pim->lastEventProcessId_ = Info->Header.CurrentProcess.Context;

			const char *typeStr = rootkitEventTypeToString( Info->EventType );

			char *buf = nullptr;

			int err = asprintf(
			    &buf,
			    "BDINT [rootkit]: type = %s, rule_id = '%s', rule_name = '%s',"
			    " severity = %u, description = '%s',"
			    " imageName = '%s', pid = %u, eventUUID = %s, beta = %u,"
			    " feedback_only = %u, MITRE ID = T%u",
			    typeStr, Info->RuleId, Info->RuleName, Info->Severity, Info->Description,
			    Info->Header.CurrentProcess.ImageName, Info->Header.CurrentProcess.Pid, eventUUID.c_str(), beta,
			    feedback, Info->Header.MitreID );

			if ( err > 0 && buf ) {
				std::unique_ptr<char, cfreeFunc> pb( buf, std::free );
				bdvmi::logger << bdvmi::WARNING << buf << std::flush;
			}

			// 调用 RootkitAnalyzer 模块做进一步的行为分析（当前实现为轻量级同步分析）
			pim->processRootkitEvent( Info, eventUUID );

			break;
		}

		case introEventMessage: // No longer used
		default:
			bdvmi::logger
			    << bdvmi::WARNING
			    << "An unsupported event class has been received from the memory introspection engine ("
			    << std::hex << std::showbase << EventClass << ")" << std::flush;
			break;
	}

	return INT_STATUS_SUCCESS;
}
//用于格式化和打印调试信息
INTSTATUS IntrocoreManager::IntTracePrint( const CHAR *File, DWORD Line, const CHAR *Format, ... )
{
	char    buf[1024] = {};
	va_list ap;

	va_start( ap, Format );
	vsnprintf( buf, sizeof( buf ), Format, ap );
	va_end( ap );

	long l = strlen( buf ) - 1;

	while ( l >= 0 && isspace( buf[l] ) ) {
		buf[l] = 0;
		--l;
	}

	if ( buf[0] )
		bdvmi::logger << bdvmi::DEBUG << ( File ? File : "(null)" ) << " : " << std::dec << Line << " " << buf
		              << std::flush;

#ifdef _DEBUG
	if ( buf[0] && debugOut_ )
		*debugOut_ << ( File ? File : "(null)" ) << " : " << Line << " " << buf << std::endl;
#endif

	return INT_STATUS_SUCCESS;
}
//分配内存
INTSTATUS IntrocoreManager::MemAllocWithTagAndInfo( void **Address, size_t Size, DWORD /* Tag */ )
{
	*Address = calloc( 1, Size );

	if ( *Address == nullptr )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}
//释放内存
INTSTATUS IntrocoreManager::MemFreeWithTagAndInfo( void **Address, DWORD /* Tag */ )
{
	if ( Address ) {
		free( *Address );
		*Address = nullptr;
	}

	return INT_STATUS_SUCCESS;
}

//
// According to Andrei Luțaș, this callback is meant to help introcore avoid
// using too much RAM and thus being a target of the OOM killer. The logic
// behind it is tuned for the Xen SVA which implements guest mappings in an
// nifty way: they add up to the total RAM size instead of consuming it. It's
// actually transparent to the kernel (the stats in /proc/meminfo are not
// affected).
//
// On KVM, however, the guest mappings are actual anonymous mappings that add
// up to the total hvmi RSS, which in turn trips the memory usage employed by
// introcore. The option `disableQueryHeap` is meant to allow disabling the
// said logic and instead (coupled with the OOM killer being disabled for hvmi)
// rely on the kernel to free up as much as possible RAM by pushing all idle
// pages to swap.
//
INTSTATUS IntrocoreManager::QueryHeapSize( SIZE_T *TotalHeapSize, SIZE_T *FreeHeapSize )
{
	if ( !TotalHeapSize || !FreeHeapSize )
		return INT_STATUS_UNSUCCESSFUL;

	*TotalHeapSize = *FreeHeapSize = 0;

	std::ifstream in( "/proc/self/statm" );

	if ( !in )
		return INT_STATUS_UNSUCCESSFUL;

	SIZE_T vmsize = 0, rss, shared, text, lib, data = 0;

	in >> vmsize >> rss >> shared >> text >> lib >> data;

	if ( !vmsize )
		return INT_STATUS_UNSUCCESSFUL;

	data *= static_cast<size_t>( sysconf( _SC_PAGESIZE ) );

	struct rlimit limit;

	if ( getrlimit( RLIMIT_DATA, &limit ) )
		return INT_STATUS_UNSUCCESSFUL;

	if ( limit.rlim_cur != RLIM_INFINITY ) {
		*TotalHeapSize = limit.rlim_cur;

		if ( disableQueryHeap )
			*FreeHeapSize = *TotalHeapSize;
		else
			*FreeHeapSize = *TotalHeapSize - data;

		return INT_STATUS_SUCCESS;
	}

	std::ifstream minfo( "/proc/meminfo" );

	if ( !minfo )
		return INT_STATUS_UNSUCCESSFUL;

	std::string              line;
	static const std::string availStr = "MemAvailable:";
	static const std::string totalStr = "MemTotal:";

	while ( std::getline( minfo, line ) ) {
		if ( line.compare( 0, availStr.length(), availStr ) == 0 ) {
			std::stringstream ss( line.substr( availStr.length() ) );
			ss >> *FreeHeapSize;
			*FreeHeapSize *= 1024; // They give it in kb.
		} else if ( line.compare( 0, totalStr.length(), totalStr ) == 0 ) {
			std::stringstream ss( line.substr( totalStr.length() ) );
			ss >> *TotalHeapSize;
			*TotalHeapSize *= 1024; // They give it in kb.
		}

		// Short-circuit all the string parsing.
		if ( *TotalHeapSize != 0 && *FreeHeapSize != 0 ) {
			if ( disableQueryHeap )
				*FreeHeapSize = *TotalHeapSize;
			return INT_STATUS_SUCCESS;
		}
	}

	if ( *TotalHeapSize == 0 || *FreeHeapSize == 0 )
		return INT_STATUS_UNSUCCESSFUL;

	if ( disableQueryHeap )
		*FreeHeapSize = *TotalHeapSize;

	return INT_STATUS_SUCCESS;
}

void IntrocoreManager::IntEnterDebugger()
{
	bdvmi::logger << bdvmi::ERROR << "Introspection engine fatal error, shutting down" << std::flush;
	g_stop = 1;
}

INTSTATUS IntrocoreManager::InjectTrap( void *GuestHandle, DWORD CpuNumber, BYTE TrapNumber, DWORD ErrorCode,
                                        QWORD Cr2 )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

#ifndef NDEBUG
	bdvmi::logger << bdvmi::DEBUG << "Injecting trap " << std::hex << std::showbase << TrapNumber
	              << ", error code = " << ErrorCode << ", cr2 = " << Cr2 << std::flush;
#endif

	if ( CpuNumber == IG_CURRENT_VCPU )
		CpuNumber = pim->currentCpu_;

	if ( !pim->driver_.injectTrap( CpuNumber, TrapNumber, ErrorCode, Cr2 ) )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}
//加载白名单
bool IntrocoreManager::loadExceptions( const std::string &file )
{
	if ( file.empty() )
		return false;

	std::ifstream in( file.c_str(), std::ios::in | std::ios::binary );

	if ( !in ) {
		bdvmi::logger << bdvmi::ERROR << "Can't open exceptions file: " << file << std::flush;
		return false;
	}

	in.seekg( 0, in.end );
	int length = in.tellg();
	in.seekg( 0, in.beg );

	std::vector<char> buffer( length );

	in.read( &buffer[0], length );

	if ( !in ) {
		bdvmi::logger << bdvmi::ERROR << "Error reading exceptions file: " << file << std::flush;
		return false;
	}

	in.close();

	// It's either this conversion or manual specialization for vector<char>
	std::string            strBuffer( &buffer[0], buffer.size() );
	std::hash<std::string> hashFn;

	size_t newHash = hashFn( strBuffer );

	if ( newHash == exceptionsHash_ )
		return true;

	INTSTATUS ret = iface_.UpdateExceptions( this, reinterpret_cast<PBYTE>( &buffer[0] ), length, 0 );
	if ( !INT_SUCCESS( ret ) ) {
		bdvmi::logger << bdvmi::ERROR << "Couldn't set exceptions (format?) from file: " << file << std::flush;
		return false;
	}

	iface_.GetExceptionsVersion( this, &exceptionsVerMajor_, &exceptionsVerMinor_, &exceptionsBuildNo_ );

	bdvmi::logger << bdvmi::INFO << "Successfully loaded exceptions file: " << file << ", version: " << std::dec
	              << exceptionsVerMajor_ << "." << exceptionsVerMinor_ << "." << exceptionsBuildNo_ << std::flush;

	exceptionsHash_ = newHash;

	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		settings_.pendingViolations_ = true;
	}

	updateUserExclusions();

	return true;
}
//更新白名单
INTSTATUS
IntrocoreManager::updateExceptions()
{
	if ( !introEnabled_ )
		return INT_STATUS_UNSUCCESSFUL;

	bool loaded = false;

	try {

		loaded = this->loadExceptions( settings_.exceptionsFile_ );

	} catch ( ... ) {
		return INT_STATUS_UNSUCCESSFUL;
	}

	if ( !loaded ) {
		bdvmi::logger << bdvmi::ERROR << "No exceptions file could be loaded, THIS WILL LEAD TO FALSE POSITIVES"
		              << std::flush;

		return INT_STATUS_UNSUCCESSFUL;
	}

	return INT_STATUS_SUCCESS;
}

void IntrocoreManager::updateUserExclusions()
{
	HvmiSettings localSettings;

	{
		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		localSettings = settings_;
	}

	if ( !localSettings.pendingViolations_ )
		return;

	iface_.FlushAlertExceptions( this );

	for ( auto &&item : localSettings.violations_ ) {
		static unsigned long context = 0;

		static_assert( sizeof( item.violation ) >= ALERT_EXCEPTION_SIZE, "alert exception size mismatch" );
		INTSTATUS ret =
		    iface_.AddExceptionFromAlert( this, &item.violation, item.type, !!item.version, context++ );

		if ( !INT_SUCCESS( ret ) )
			bdvmi::logger << bdvmi::ERROR << "Failed to add exception from alert: " << std::hex
			              << std::showbase << ret << std::flush;
	}

	if ( !localSettings.violations_.empty() )
		bdvmi::logger << bdvmi::INFO << "Loaded user exceptions" << std::flush;

	std::lock_guard<std::mutex> guard( settings_.mutex_ );
	settings_.pendingViolations_ = false;
}

INTSTATUS IntrocoreManager::updateProtections()
{
	INTSTATUS ret = INT_STATUS_SUCCESS;

	if ( !introEnabled_ || !guestOSDetected_ || g_stop )
		return INT_STATUS_UNSUCCESSFUL;

	try {
		HvmiSettings localSettings;

		{
			std::lock_guard<std::mutex> guard( settings_.mutex_ );
			localSettings = settings_;
		}

		if ( !localSettings.umEnabled_ )
			return INT_STATUS_SUCCESS;

		for ( auto &&pps : localSettings.oldProtectedProcesses_ ) {
			// Remove old processes no longer protected
			if ( localSettings.protectedProcesses_.find( pps.first ) ==
			     localSettings.protectedProcesses_.end() ) {
				addRemProtectedProcessByOS( pps.first, 0, FALSE, 0 );
				bdvmi::logger << bdvmi::INFO << "Removing protection for process: " << pps.first
				              << std::flush;
			}
		}

		for ( auto &&pps : localSettings.protectedProcesses_ ) {

			auto i = localSettings.oldProtectedProcesses_.find( pps.first );

			if ( i != localSettings.oldProtectedProcesses_.end() )
				// Process already protected with the same flags
				if ( pps.second == i->second )
					continue;

			bdvmi::logger << bdvmi::INFO << ( pps.second.unprotect_ ? "Removing" : "Adding" )
			              << " protection for process: " << pps.first << " with flags: " << std::hex
			              << std::showbase << pps.second.flags_ << std::flush;

			ret = addRemProtectedProcessByOS( pps.first, ( DWORD )pps.second.flags_,
			                                  pps.second.unprotect_ ? FALSE : TRUE, pps.second.id_ );

			if ( !INT_SUCCESS( ret ) )
				bdvmi::logger << bdvmi::ERROR << "AddRemoveProtectedProcess() has failed: " << std::hex
				              << std::showbase << ret << std::flush;
		}

		std::lock_guard<std::mutex> guard( settings_.mutex_ );
		settings_.oldProtectedProcesses_ = settings_.protectedProcesses_;
	} catch ( ... ) {
		ret = INT_STATUS_UNSUCCESSFUL;
	}

	return ret;
}

INTSTATUS IntrocoreManager::updateLiveUpdate()
{
	INTSTATUS ret = INT_STATUS_UNSUCCESSFUL;

	try {
		std::string liveUpdateFile;

		{
			std::lock_guard<std::mutex> guard( settings_.mutex_ );
			liveUpdateFile = settings_.liveUpdateFile_;
		}

		PBYTE liveUpdateBuf  = nullptr;
		DWORD liveUpdateSize = 0;

		if ( mapLiveUpdateFile( liveUpdateFile, liveUpdateBuf, liveUpdateSize ) )
			return iface_.UpdateSupport( this, liveUpdateBuf, liveUpdateSize );
	} catch ( ... ) {
		ret = INT_STATUS_UNSUCCESSFUL;
	}

	return ret;
}

IntrocoreManager::PostEventAction IntrocoreManager::postEventAction()
{
	PostEventAction ret = postEventAction_;

	switch ( ret ) {
		case POST_EVENT_ACTION_INJECT_AGENT_KILLER:
		case POST_EVENT_ACTION_SET_PROTECTED_PROCESSES:
			postEventAction_ = POST_EVENT_ACTION_NONE;
			break;
		default:
			break;
	}

	return ret;
}

INTSTATUS
IntrocoreManager::updateIntrocoreOptions( const HvmiSettings &settings )
{
	if ( settings.introspectionOptions_ == introspectionOptions_ )
		return INT_STATUS_SUCCESS;

	INTSTATUS ret = iface_.ModifyDynamicOptions( this, settings.introspectionOptions_ );

	if ( INT_SUCCESS( ret ) )
		introspectionOptions_ = settings.introspectionOptions_;

	return ret;
}
//激活自省通知
INTSTATUS IntrocoreManager::NotifyIntrospectionActivated( void *GuestHandle )
{
	START_FAILING_IF_FUZZING();

	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	pim->introActivated_        = true;
	pim->guestHookEventPending_ = true;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::NotifyIntrospectionDetectedOs( void *GuestHandle, PGUEST_INFO GuestInfo )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim || !GuestInfo )
		return INT_STATUS_UNSUCCESSFUL;

	pim->guestType_        = GuestInfo->Type;
	pim->guestVersion_     = GuestInfo->OsVersion;
	pim->guest64_          = !!GuestInfo->Guest64;
	pim->guestBuildNumber_ = GuestInfo->BuildNumber;
	pim->guestOSDetected_  = true;
	// GuestInfo->StartupTime is not yet available here.

	pim->postEventAction_ = POST_EVENT_ACTION_SET_PROTECTED_PROCESSES;
	pim->applyHookLifecyclePolicies();

	return INT_STATUS_SUCCESS;
}
//请求VCPUS暂停
INTSTATUS IntrocoreManager::RequestVcpusPause( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->driver_.pause() )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RequestVcpusResume( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->driver_.unpause() )
		return INT_STATUS_UNSUCCESSFUL;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RegisterDescriptorTableHandler( void *                                GuestHandle,
                                                            PFUNC_IntIntroDescriptorTableCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.enableDescriptorEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->descriptorCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::UnregisterDescriptorTableHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( !pim->eventManager_.disableDescriptorEvents() )
		return INT_STATUS_UNSUCCESSFUL;

	pim->descriptorCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::SetIntroEmulatorContext( void *GuestHandle, DWORD /* CpuNumber */, QWORD VirtualAddress,
                                                     DWORD BufferSize, PBYTE Buffer )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	uint32_t size = sizeof( pim->emulatorCtx_.data_ );

	if ( BufferSize < size )
		size = BufferSize;

	pim->emulatorCtx_.address_ = VirtualAddress;
	pim->emulatorCtx_.size_    = size;
	memcpy( pim->emulatorCtx_.data_, Buffer, size );

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::GetAgentContent( void * /* GuestHandle */, DWORD /* AgentTag */, BOOLEAN /* Is64 */,
                                             DWORD * /* Size */, PBYTE * /* Content */ )
{
	return INT_STATUS_UNSUCCESSFUL;
}

INTSTATUS IntrocoreManager::ToggleRepOptimization( void *GuestHandle, BOOLEAN Enable )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	if ( pim->driver_.setRepOptimizations( !!Enable ) )
		return INT_STATUS_SUCCESS;

	return INT_STATUS_UNSUCCESSFUL;
}

INTSTATUS IntrocoreManager::NotifyIntrospectionDeactivated( void * /* GuestHandle */ )
{
	g_stop = 1;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::RegisterEventInjectionHandler( void *GuestHandle, PFUNC_IntEventInjectionCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->injectionCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::NotifyIntrospectionErrorState( void *GuestHandle, INTRO_ERROR_STATE Error,
                                                           PINTRO_ERROR_CONTEXT Context )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	switch ( Error ) {
		case intErrProcNotProtectedNoMemory:
			bdvmi::logger << bdvmi::WARNING << "Out of memory: can't protect process "
			              << Context->ProcessProtection.Process.ImageName << " (pid " << std::dec
			              << Context->ProcessProtection.Process.Pid << ")" << std::flush;
			break;
		case intErrProcNotProtectedInternalError:
			bdvmi::logger << bdvmi::WARNING << "Internal error: can't protect process "
			              << Context->ProcessProtection.Process.ImageName << " (pid " << std::dec
			              << Context->ProcessProtection.Process.Pid << ")" << std::flush;
			break;
		default:
			break;
	}

	pim->introActivated_        = false;
	pim->introErrorState_       = errorStateToString( Error );
	pim->guestHookEventPending_ = true;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::UnregisterEventInjectionHandler( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->injectionCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::ReleaseBuffer( void *GuestHandle, void *AgentContent, DWORD AgentSize )
{
	if ( !GuestHandle || !AgentContent || !AgentSize )
		return INT_STATUS_UNSUCCESSFUL;

	munmap( AgentContent, AgentSize );

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::NotifyScanEngines( void * /* GuestHandle */, void * /* Parameters */ )
{
	return INT_STATUS_NOT_SUPPORTED;
	;
}

bool IntrocoreManager::startTimer()
{
	if ( timerThread_.joinable() ) // already running
		return false;

	stopTimer_ = false;

	// Move-construct the thread
	timerThread_ = std::thread( &IntrocoreManager::introTimerCallback, this );

	return true;
}

void IntrocoreManager::notifySessionOver( bdvmi::GuestState guestState )
{
	// For both shutdown-in-progress and post-shutdown states, the guest is no longer in a reliable
	// state for cleanup operations that require querying registers or injecting agents. Treat any
	// non-running state as "guest not running" to avoid triggering Introcore bugchecks during
	// teardown (common on Xen domain crash/destroy paths).
	guestNotRunning_ = ( guestState != bdvmi::RUNNING );

	if ( !guestNotRunning_ )
		return;

	IG_GUEST_POWER_STATE powerState = intGuestPowerStateShutDown;

	if ( guestState == bdvmi::SHUTDOWN_IN_PROGRESS )
		powerState = intGuestPowerStateTerminating;

	// Tell introcore to not bother to uninit - the guest has already vanished.
	iface_.NotifyGuestPowerStateChange( this, powerState );
}

void IntrocoreManager::introTimerCallback()
{
	while ( !stopTimer_ ) {
		PFUNC_IntIntroTimerCallback callback = timerCallback_;

		if ( callback )
			callback( this );

		time_t now = time( nullptr );

		if ( now > lastStateUpdate_ + 120 ) {
			driver_.update();
			lastStateUpdate_ = now;
		}

		sleep( 1 ); // YAYEY!
	}
}

unsigned short IntrocoreManager::currentInstructionLength( unsigned short vcpu )
{
	BYTE insnLen = 0;

	INTSTATUS ret = iface_.GetCurrentInstructionLength( this, vcpu, &insnLen );

	if ( INT_SUCCESS( ret ) )
		return insnLen;

	if ( ret == INT_STATUS_PAGE_NOT_PRESENT || ret == INT_STATUS_NO_MAPPING_STRUCTURES )
		return 0;
	else
		return 1;
}

void IntrocoreManager::saveLastEvent( INTRO_EVENT_TYPE eventType, void *event, const std::string &eventUUID )
{
	// Flags it at the same offset for all violation events, just using the EPT one for convenience
	EVENT_EPT_VIOLATION *dummy = ( EVENT_EPT_VIOLATION * )event;

	switch ( eventType ) {
		case introEventEptViolation:
		case introEventInjectionViolation:
		case introEventTranslationViolation:
		case introEventMsrViolation:
		case introEventIntegrityViolation:
		case introEventCrViolation:
		case introEventXcrViolation:
		case introEventDtrViolation:
		case introEventProcessCreationViolation:
		case introEventModuleLoadViolation:
		case introEventRootkitViolation:
			isLastEventInUserspace_ = ( ( dummy->Header.Flags & ALERT_FLAG_NOT_RING0 ) != 0 );
			break;
		default:
			break;
	}

	if ( violationAgentsPending_ )
		return; // A violation event triggered on-violation agents injection.

	lastEvent_.actionTaken = PA_LOG;
	lastEvent_.eventUUID   = eventUUID;

	switch ( eventType ) {
		case introEventEptViolation:
			lastEvent_.event.eptViolation = *( PEVENT_EPT_VIOLATION )event;
			break;
		case introEventInjectionViolation:
			lastEvent_.event.memCopyViolation = *( PEVENT_MEMCOPY_VIOLATION )event;
			break;
		case introEventTranslationViolation:
			lastEvent_.event.translationViolation = *( PEVENT_TRANSLATION_VIOLATION )event;
			break;
		case introEventMsrViolation:
			lastEvent_.event.msrViolation = *( PEVENT_MSR_VIOLATION )event;
			break;
		case introEventIntegrityViolation:
			lastEvent_.event.integrityViolation = *( PEVENT_INTEGRITY_VIOLATION )event;
			break;
		case introEventCrViolation:
			lastEvent_.event.crViolation = *( PEVENT_CR_VIOLATION )event;
			break;
		case introEventXcrViolation:
			lastEvent_.event.xcrViolation = *( PEVENT_XCR_VIOLATION )event;
			break;
		case introEventDtrViolation:
			lastEvent_.event.dtrViolation = *( PEVENT_DTR_VIOLATION )event;
			break;
		case introEventProcessCreationViolation:
			lastEvent_.event.processCreationViolation = *( PEVENT_PROCESS_CREATION_VIOLATION )event;
			break;
		case introEventModuleLoadViolation:
			lastEvent_.event.moduleLoadViolation = *( PEVENT_MODULE_LOAD_VIOLATION )event;
			break;
		case introEventEnginesDetectionViolation:
			lastEvent_.event.enginesDetectionViolation = *( PEVENT_ENGINES_DETECTION_VIOLATION )event;
			break;
		case introEventRootkitViolation:
			lastEvent_.event.rootkitViolation = *( PEVENT_ROOTKIT_VIOLATION )event;
			break;
		case introEventMessage:
		// Not saving these, as what we're saving serves as context for
		// introspection agent events, and messages can't trigger agent
		// injection. Fall-through.
		case introEventProcessEvent:
		// Not saving these, as what we're saving serves as context for
		// introspection agent events, and process events can't trigger
		// agent injection. Fall-through.
		case introEventAgentEvent:
		// Not saving these, as what we're saving serves as context for
		// introspection agent events, and here it would be pointless.
		case introEventModuleEvent:
		case introEventCrashEvent:
		case introEventExceptionEvent:
		case introEventConnectionEvent:
			return;
	}

	lastEvent_.eventType = eventType;
}

std::string IntrocoreManager::generateEventUUID( INTRO_EVENT_TYPE eventType ) const
{
	switch ( eventType ) {
		case introEventEptViolation:
		case introEventInjectionViolation:
		case introEventTranslationViolation:
		case introEventMsrViolation:
		case introEventIntegrityViolation:
		case introEventCrViolation:
		case introEventXcrViolation:
		case introEventDtrViolation:
		case introEventConnectionEvent:
		case introEventModuleLoadViolation:
		case introEventProcessCreationViolation:
		case introEventEnginesDetectionViolation:
		case introEventRootkitViolation:
			return newUUID();
		default:
			break;
	}

	return "";
}

void IntrocoreManager::getStartupTime()
{
	if ( guestStartupTime_ != IG_INVALID_TIME || !isGuestWindows() )
		return;

	GUEST_INFO guestInfo;

	INTSTATUS ret = iface_.GetGuestInfo( this, &guestInfo );
	if ( INT_SUCCESS( ret ) )
		guestStartupTime_ = guestInfo.StartupTime;
}

void IntrocoreManager::processLogAgentEvent( const PEVENT_AGENT_EVENT info )
{
	namespace fs = std::experimental::filesystem;

	static constexpr int WIN_ERROR_FILE_NOT_FOUND = 0x2;
	static constexpr int WIN_ERROR_PATH_NOT_FOUND = 0x3;

	// TODO: this might be spammy - will log an event for every log file chunk sent from the guest.
	if ( availableLogDiskSpace_ || info->Event != agentMessage )
		bdvmi::logger << bdvmi::DEBUG << "BDINT [log tool]: state = " << agentEventToString( info->Event )
		              << ", error code: " << std::dec << static_cast<int>( info->ErrorCode ) << std::flush;

	switch ( info->Event ) {
		case agentTerminated:
		case agentError:
			cancellingLogExtraction_ = false;
			signalAgentFinished();
			return;
		case agentStarted:
			return;
		case agentMessage:
			break; // Handled below.
		case agentInjected:
		case agentInitialized:
		case agentInvalid:
		default:
			return; // We only care about agentMessage going forward.
	}

	switch ( info->LogGatherEvent.Header.EventType ) {
		case lgtEventData:
			break;
		case lgtEventError:
			if ( isGuestWindows() ) {
				switch ( info->LogGatherEvent.ErrorEvent.ErrorCode ) {
					case WIN_ERROR_FILE_NOT_FOUND:
					case WIN_ERROR_PATH_NOT_FOUND:
					default:
						break;
				}
			} else {
				switch ( info->LogGatherEvent.ErrorEvent.ErrorCode ) {
					case ENOENT:
					default:
						break;
				}
			}
			return;
		default:
			return;
	}

	std::string fileName = logsDir_ + "/" + utf16ToUtf8( info->LogGatherEvent.DataEvent.FileName );

	if ( availableLogDiskSpace_ ) {
		fs::space_info si = fs::space( logsDir_ );

		if ( si.available < 512 * 1024 * 1204 ) { // Less than 512MB.
			bdvmi::logger << bdvmi::WARNING
			              << "BDINT [log tool]: not enough disk space, cancelling log collection for file "
			              << fileName << std::flush;
			availableLogDiskSpace_   = false;
			cancellingLogExtraction_ = true;
			postEventAction_         = POST_EVENT_ACTION_INJECT_AGENT_KILLER;
		}
	}

	if ( !availableLogDiskSpace_ )
		return;

	std::ofstream out( fileName.c_str(), std::ios_base::out | std::ios_base::binary | std::ios_base::app );

	bdvmi::logger << bdvmi::DEBUG << "BDINT [log tool]: opening file " << fileName << " "
	              << ( !out ? "failed" : "succeeded" ) << ", about to write " << std::dec
	              << info->LogGatherEvent.DataEvent.DataSize << " bytes" << std::flush;
	if ( !out )
		return;

	out.write( reinterpret_cast<const char *>( info->LogGatherEvent.DataEvent.Data ),
	           info->LogGatherEvent.DataEvent.DataSize );
}

void IntrocoreManager::processAgentKillerEvent( const PEVENT_AGENT_EVENT info )
{
	long errorCode = ( isGuestWindows() ? static_cast<unsigned int>( info->ErrorCode ) : info->ErrorCode );

	bdvmi::logger << bdvmi::DEBUG << "BDINT [agent killer]: state = " << agentEventToString( info->Event )
	              << ", error code: " << std::dec << errorCode << std::flush;

	switch ( info->Event ) {
		case agentStarted:
			killerStarted_ = true;
			break;
		case agentInjected:
			killerInjected_ = true;
			break;
		case agentInitialized:
			killerInitialized_ = true;
			break;
		case agentTerminated:
		case agentError:
		case agentMessage:
		case agentInvalid:
		default:
			break;
	}

	if ( !cancellingLogExtraction_ && killerInjected_ && killerInitialized_ && killerStarted_ )
		signalAgentFinished();
}

void IntrocoreManager::processCustomAgentEvent( const PEVENT_AGENT_EVENT info )
{
	long errorCode = ( isGuestWindows() ? static_cast<unsigned int>( info->ErrorCode ) : info->ErrorCode );

	bdvmi::logger << bdvmi::DEBUG << "BDINT [custom tool]: state = " << agentEventToString( info->Event )
	              << ", error code: " << std::dec << errorCode << std::flush;

	switch ( info->Event ) {
		case agentTerminated:
		case agentError:
			signalAgentFinished();
			break;
		case agentStarted:
			break;
		case agentInjected:
		case agentInitialized:
		case agentMessage:
		case agentInvalid:
		default:
			break;
	}
}

void IntrocoreManager::processRootkitEvent( const PEVENT_ROOTKIT_VIOLATION info, const std::string &eventUUID )
{
	if ( !info )
		return;

	const uint32_t fam = classifyRootkitViolationFamily( *info );
	if ( fam != eptOptFamilyUnknown )
		handleHookLifecycleTrigger( fam, kEptOptAnyView, 0, 0, info->RuleName );

	RootkitAnalyzer::analyze( *info, eventUUID );
}

bool IntrocoreManager::mapFile( const std::string &filename, PBYTE &bytes, DWORD &size ) const
{
	struct stat st;

	if ( stat( filename.c_str(), &st ) != 0 ) {
		bdvmi::logger << bdvmi::WARNING << "Error getting file size for " << filename << " ("
		              << strerror( errno ) << ")" << std::flush;
		return false;
	}

	size = st.st_size;

	int fd = open( filename.c_str(), O_RDONLY );

	if ( fd == -1 ) {
		bdvmi::logger << bdvmi::WARNING << "Error opening file " << filename << " (" << strerror( errno ) << ")"
		              << std::flush;
		return false;
	}

	void *mapping = mmap( nullptr, st.st_size, PROT_READ, MAP_SHARED, fd, 0 );

	close( fd );

	if ( mapping == MAP_FAILED ) {
		bdvmi::logger << bdvmi::WARNING << "Error mapping file " << filename << " (" << strerror( errno ) << ")"
		              << std::flush;
		return false;
	}

	bytes = static_cast<PBYTE>( mapping );

	return true;
}

std::string IntrocoreManager::stdoutFile() const
{
	if ( isGuestWindows() )
		return "%TEMP%\\output.log";

	return "/tmp/output.log";
}

void IntrocoreManager::waitForAgent( int timeout )
{
	std::unique_lock<std::mutex> lock( cvMutex_ );

	if ( timeout == 0 )
		cv_.wait( lock, [this] { return !isAgentRunning_; } );
	else
		cv_.wait_for( lock, std::chrono::seconds( timeout ), [this] { return !isAgentRunning_; } );
}

void IntrocoreManager::signalAgentFinished()
{
	{ // lock scope
		std::unique_lock<std::mutex> lock( cvMutex_ );
		isAgentRunning_ = false;
	}

	cv_.notify_one();
}

void IntrocoreManager::processVerdict( const void *info, HvmiEventHandler::Action &action, PrimaryAction &actionTaken )
{
	const PEVENT_EPT_VIOLATION dummy = ( PEVENT_EPT_VIOLATION )info;

	if ( dummy->Header.Action != introGuestNotAllowed )
		return;

	// System processes are earmarked by introcore. It makes no sense to search in our list
	// of "regular" protected processes.
	if ( dummy->Header.Flags & ALERT_FLAG_SYSPROC ) {
		if ( dummy->Header.Flags & ( ALERT_FLAG_FEEDBACK_ONLY | ALERT_FLAG_BETA ) ) {
			action      = HvmiEventHandler::ACT_ALLOW;
			actionTaken = PA_LOG;
		} else {
			// Introcore has already killed the process / taken action.
			// Might as well tell log that that's the case (event if that's post-factum).
			action      = HvmiEventHandler::ACT_SKIP;
			actionTaken = PA_DENY;
		}
	} else
		settings_.getAction( isLastEventInUserspace(), lastEventProcessId(), action, actionTaken );

	lastEvent_.actionTaken = actionTaken;

	if ( action == HvmiEventHandler::ACT_SHUTDOWN && ( dummy->Header.Flags & ALERT_FLAG_BETA ) == 0 ) {
		bdvmi::logger << bdvmi::INFO << "Shutting the domain down" << std::flush;
		driver_.shutdown();
	}
}

void IntrocoreManager::setTaskAgent( const Tool &agent )
{
	std::lock_guard<std::mutex> lock( activeAgentMutex_ );

	generateToolLogDir( agent );

	isTaskAgentActive_ = true;
	taskAgent_         = agent;
}

bool IntrocoreManager::taskAgent( Tool &agent )
{
	std::lock_guard<std::mutex> lock( activeAgentMutex_ );

	if ( !isTaskAgentActive_ )
		return false;

	agent = taskAgent_;

	return true;
}

void IntrocoreManager::resetTaskAgent()
{
	std::lock_guard<std::mutex> lock( activeAgentMutex_ );

	isTaskAgentActive_ = false;
}

std::string IntrocoreManager::logsDirTimestamp() const
{
	std::lock_guard<std::mutex> lock( activeAgentMutex_ );

	return logsDirTimestamp_;
}

void IntrocoreManager::reportOnTask( unsigned status, long errorCode )
{
	Tool t;

	if ( !taskAgent( t ) )
		return;

	toolError( errorCode );

	ToolStatusHelper tsh( DOMAIN_UUID, sessionId_, t, settings_.internalFeedback_, false );
	tsh.errorCode( errorCode );
	tsh.reportStatus( status );
}

bool IntrocoreManager::generateToolLogDir( const Tool &tool )
{
	namespace fs = std::experimental::filesystem;

	logsDirTimestamp_ = std::string( "not yet son" );

	logsDir_ = "./logs/" + domainUuid_ + "_" + domainName_ + "/" + tool.toolName_ + "_" +
	    tool.toolId_; // TODO: Add timestamp.

	std::error_code ec;

	if ( !fs::exists( logsDir_, ec ) ) {
		fs::create_directories( logsDir_, ec );

		if ( ec ) {
			bdvmi::logger << bdvmi::WARNING << "Error creating logs directory " << logsDir_ << " for tool "
			              << tool.toolId_ << ": " << ec.message() << std::flush;
			return false;
		}
	}

	bdvmi::logger << bdvmi::DEBUG << "Created log directory at: " << logsDir_ << std::flush;

	return true;
}

void IntrocoreManager::debugCommandsCallback()
{
	using namespace std;

	string inPipe = "/tmp/" + domainUuid_ + ".fifo.in";

	remove( inPipe.c_str() );

	if ( mkfifo( inPipe.c_str(), S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP ) ) {
		bdvmi::logger << bdvmi::ERROR << "Could not create debug input pipe! Aborting" << std::flush;
		return;
	}

	bdvmi::logger << bdvmi::INFO << "Debug pipe listening on: " << inPipe << std::flush;

	struct pollfd fd           = {};
	constexpr int timeoutMsecs = 500;

	// Open read-write to keep at least one writer endpoint attached; otherwise a FIFO opened
	// read-only can spin on POLLHUP when there is no external writer.
	fd.fd     = open( inPipe.c_str(), O_RDWR | O_NONBLOCK );
	fd.events = POLLIN | POLLERR | POLLHUP;

	if ( fd.fd < 0 ) {
		bdvmi::logger << bdvmi::WARNING << "Failed to open debug pipe: " << strerror( errno ) << std::flush;
		remove( inPipe.c_str() );
		return;
	}

	string content;
	struct HookLifecycleConsistencySnapshot
	{
		struct FamilyRegStats
		{
			size_t   keys{ 0 };
			uint64_t refs{ 0 };
			size_t   driftKeys{ 0 };
		};

		size_t activeKeys{ 0 };
		uint64_t activeRefs{ 0 };
		size_t modeDriftKeys{ 0 };
		std::unordered_map<uint32_t, size_t> modeDriftByFamily;
		std::unordered_map<uint32_t, FamilyRegStats> regsByFamily;
	};

	auto collectHookLifecycleConsistency = [&]() {
		HookLifecycleConsistencySnapshot snapshot;
		HvmiSettings::EptOptConfig cfgSnapshot;
		std::unordered_map<uint32_t, std::string> modeOverridesSnapshot;

		{
			std::lock_guard<std::mutex> guard( settings_.mutex_ );
			cfgSnapshot = settings_.eptOpt_;
		}
		{
			std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
			modeOverridesSnapshot = deferredVerifyFamilyModeOverrides_;
		}
		{
			std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
			for ( const auto &itReg : hookLifecycleRegistrationModesByKey_ ) {
				if ( itReg.second.refs == 0U )
					continue;

				++snapshot.activeKeys;
				snapshot.activeRefs += itReg.second.refs;

				auto &familyStats = snapshot.regsByFamily[itReg.first.family];
				++familyStats.keys;
				familyStats.refs += itReg.second.refs;

				const HookLifecycleMode expectedMode =
				    resolveHookLifecycleModeForFamily( cfgSnapshot, modeOverridesSnapshot, itReg.first.family );
				if ( hookLifecycleModeToWireValue( expectedMode ) == itReg.second.effectiveMode )
					continue;

				++snapshot.modeDriftKeys;
				++snapshot.modeDriftByFamily[itReg.first.family];
				++familyStats.driftKeys;
			}
		}

		return snapshot;
	};

	while ( !stopDebugCommandsThread_ && !g_stop ) {
		int ret = poll( &fd, 1, timeoutMsecs );

		if ( ret < 0 ) {
			bdvmi::logger << bdvmi::WARNING << "Debug pipe poll() fail: " << strerror( errno )
			              << std::flush;
			break;
		}

		if ( ret > 0 ) {
			if ( fd.revents & ( POLLERR | POLLNVAL ) ) {
				bdvmi::logger << bdvmi::WARNING
				              << "Debug pipe poll() returned error flags: revents=0x"
				              << std::hex << std::showbase << fd.revents << std::dec << std::noshowbase
				              << std::flush;
				usleep( 50000 );
				continue;
			}

			// No writer connected (or writer disconnected): avoid hot-looping on POLLHUP.
			if ( ( fd.revents & POLLHUP ) && !( fd.revents & POLLIN ) ) {
				usleep( 50000 );
				continue;
			}
		}

		if ( ret > 0 && ( fd.revents & POLLIN ) ) {
			char buffer[256];

			do {
				ret = read( fd.fd, buffer, sizeof( buffer ) );

			} while ( ret < 0 && errno == EINTR && !stopDebugCommandsThread_ && !g_stop );

			if ( ret < 0 ) {
				bdvmi::logger << bdvmi::WARNING << "Debug pipe read() fail: " << strerror( errno )
				              << std::flush;
				break;
			}

			if ( ret == 0 ) {
				// End-of-stream on FIFO when no external writer is attached; keep waiting.
				continue;
			}

			if ( ret > 0 ) {
				content.append( buffer, static_cast<size_t>( ret ) );

				size_t pos;

				while ( ( pos = content.find( '\n' ) ) != string::npos ) {
					std::string command = content.substr( 0, pos );
					content             = content.substr( pos + 1 );

					trim( command );

					if ( command.empty() ) // Just whitespace between newlines
						continue;

					if ( command == "trace" ) {
						bdvmi::logger.trace( true );
					} else if ( command == "notrace" ) {
						bdvmi::logger.trace( false );
					} else if ( command == "stats" ) {
						bdvmi::StatsCollector::instance().enable( true );
					} else if ( command == "nostats" ) {
						bdvmi::StatsCollector::instance().enable( false );
					} else if ( command == "dumpstats" ) {
						bdvmi::StatsCollector::instance().dump();
					} else if ( command == "ept_opt_help" ) {
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt] commands: "
						              << "ept_opt_status | ept_opt_enable <on|off> | "
						              << "ept_opt_set <key> <value> | ept_opt_verify_now | "
						              << "ept_opt_validate | ept_opt_validate_compact [top_n] | "
						              << "ept_opt_reset_counters | ept_opt_family_set_mode <id> <mode> | "
						              << "ept_opt_family_set_command <id> <cmd> | "
						              << "ept_opt_family_set_lifecycle_command <id> <cmd_spec> | "
						              << "ept_opt_family_set_cross_view_command <id> <cmd> | "
						              << "ept_opt_family_list | ept_opt_family_clear"
						              << std::flush;
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt] set keys: "
						              << "telemetry, enable, dump, open_window_ms, hot_exec_window_ms, "
						              << "hot_write_window_ms, hot_read_window_ms, cooldown_ms, "
						              << "hot_gfn_threshold, hot_gfn_emergency, budget_ms_per_tick, "
						              << "max_items_per_tick, topk, max_pages, sliding_window_ms, "
						              << "auto_open_exec, auto_open_write, auto_open_read"
						              << std::flush;
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt] deferred keys: "
						              << "deferred_verify_enable, deferred_verify_min_interval_ms, "
						              << "deferred_verify_command, deferred_verify_command_read, "
						              << "deferred_verify_command_write, deferred_verify_command_exec, "
						              << "deferred_verify_command_unknown, "
						              << "deferred_verify_command_hot_read, "
						              << "deferred_verify_command_hot_write, "
						              << "deferred_verify_command_hot_exec, "
						              << "deferred_verify_mode_default, "
						              << "deferred_verify_mode_unknown, "
						              << "deferred_verify_mode_hot_read, "
						              << "deferred_verify_mode_hot_write, "
						              << "deferred_verify_mode_hot_exec, "
						              << "deferred_verify_on_read, deferred_verify_on_write, "
						              << "deferred_verify_on_exec, "
						              << "deferred_verify_run_cross_view, "
						              << "deferred_verify_cross_view_on_read, "
						              << "deferred_verify_cross_view_on_write, "
						              << "deferred_verify_cross_view_on_exec, "
						              << "deferred_verify_cross_view_command, "
						              << "deferred_verify_cross_view_command_unknown, "
						              << "deferred_verify_cross_view_command_hot_read, "
						              << "deferred_verify_cross_view_command_hot_write, "
						              << "deferred_verify_cross_view_command_hot_exec"
						              << std::flush;
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt] deferred mode values: off | deferred | force "
						              << "(family lifecycle aliases: strict | one_shot | deferred_verify | periodic_only)"
						              << std::flush;
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt] hinted family ids: "
						              << "0=unknown 1=inline_exec 2=static_write_anchors "
						              << "3=generic_write 4=generic_read 5=internal_guard "
						              << "6=process_exec_monitor 7=runtime_write_anchors"
						              << std::flush;
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt] lifecycle command spec: "
						              << "\"<enable>|<disable>\" or \"<enable>=><disable>\" or "
						              << "\"<cmd_with_{state}>\" or \"enable:<cmd>\" or \"disable:<cmd>\" "
						              << "(state -> enable/disable)"
						              << std::flush;
					} else if ( command == "ept_opt_status" ) {
						HvmiSettings::EptOptConfig cfg;
						size_t                      rateKeys = 0;
						size_t                      familyModeOverrides = 0;
						size_t                      familyCmdOverrides = 0;
						size_t                      familyCvCmdOverrides = 0;
						size_t                      familyLifecycleCmdOverrides = 0;
						size_t                      familyHints = 0;
						size_t                      familyPolicies = 0;
						size_t                      lifecycleModes = 0;
						size_t                      lifecycleExplicitFamilies = 0;
						size_t                      lifecycleOneShotTriggered = 0;
						size_t                      lifecycleOneShotAnchorTriggered = 0;
						HookLifecycleConsistencySnapshot lifecycleConsistency;
						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							cfg = settings_.eptOpt_;
							familyPolicies = cfg.deferredVerifyFamilies.size();
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyRateMutex_ );
							rateKeys = deferredVerifyLastRunByPage_.size();
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							familyModeOverrides = deferredVerifyFamilyModeOverrides_.size();
							familyCmdOverrides = deferredVerifyFamilyCommandOverrides_.size();
							familyCvCmdOverrides = deferredVerifyFamilyCrossViewCommandOverrides_.size();
							familyLifecycleCmdOverrides = deferredVerifyFamilyLifecycleCommandOverrides_.size();
							familyHints = deferredVerifyFamilyHintsByGfn_.size();
						}
						{
							std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
							lifecycleModes = hookLifecycleEffectiveModeByFamily_.size();
							lifecycleExplicitFamilies = hookLifecycleExplicitFamilies_.size();
							lifecycleOneShotTriggered = hookLifecycleOneShotTriggeredFamilies_.size();
							lifecycleOneShotAnchorTriggered = hookLifecycleOneShotTriggeredAnchors_.size();
						}
						lifecycleConsistency = collectHookLifecycleConsistency();

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: enable=" << ( cfg.enable ? 1 : 0 )
						              << " telemetry=" << ( cfg.telemetry ? 1 : 0 )
						              << " dump=" << ( cfg.dump ? 1 : 0 )
						              << " window_ms=" << std::dec << cfg.openWindowMs
						              << " hot_exec_window_ms=" << std::dec << cfg.hotExecWindowMs
						              << " hot_write_window_ms=" << std::dec << cfg.hotWriteWindowMs
						              << " hot_read_window_ms=" << std::dec << cfg.hotReadWindowMs
						              << " cooldown_ms=" << std::dec << cfg.cooldownMs
						              << " budget_ms_per_tick=" << std::dec << cfg.budgetMsPerTick
						              << " max_items_per_tick=" << std::dec << cfg.maxItemsPerTick
						              << " deferred_verify_enable=" << ( cfg.deferredVerifyEnable ? 1 : 0 )
						              << " deferred_verify_min_interval_ms="
						              << std::dec << cfg.deferredVerifyMinIntervalMs
						              << " deferred_verify_command=\"" << cfg.deferredVerifyCommand << "\""
						              << " deferred_verify_command_read=\"" << cfg.deferredVerifyCommandRead
						              << "\""
						              << " deferred_verify_command_write=\"" << cfg.deferredVerifyCommandWrite
						              << "\""
						              << " deferred_verify_command_exec=\"" << cfg.deferredVerifyCommandExec
						              << "\""
						              << " deferred_verify_command_unknown=\""
						              << cfg.deferredVerifyCommandUnknown << "\""
						              << " deferred_verify_command_hot_read=\""
						              << cfg.deferredVerifyCommandHotRead << "\""
						              << " deferred_verify_command_hot_write=\""
						              << cfg.deferredVerifyCommandHotWrite << "\""
						              << " deferred_verify_command_hot_exec=\""
						              << cfg.deferredVerifyCommandHotExec << "\""
						              << " deferred_verify_mode_default=\""
						              << cfg.deferredVerifyModeDefault << "\""
						              << " deferred_verify_mode_unknown=\""
						              << cfg.deferredVerifyModeUnknown << "\""
						              << " deferred_verify_mode_hot_read=\""
						              << cfg.deferredVerifyModeHotRead << "\""
						              << " deferred_verify_mode_hot_write=\""
						              << cfg.deferredVerifyModeHotWrite << "\""
						              << " deferred_verify_mode_hot_exec=\""
						              << cfg.deferredVerifyModeHotExec << "\""
						              << " deferred_verify_on_read=" << ( cfg.deferredVerifyOnRead ? 1 : 0 )
						              << " deferred_verify_on_write=" << ( cfg.deferredVerifyOnWrite ? 1 : 0 )
						              << " deferred_verify_on_exec=" << ( cfg.deferredVerifyOnExec ? 1 : 0 )
						              << " deferred_verify_cross_view="
						              << ( cfg.deferredVerifyRunCrossView ? 1 : 0 )
						              << " deferred_verify_cross_view_on_read="
						              << ( cfg.deferredVerifyCrossViewOnRead ? 1 : 0 )
						              << " deferred_verify_cross_view_on_write="
						              << ( cfg.deferredVerifyCrossViewOnWrite ? 1 : 0 )
						              << " deferred_verify_cross_view_on_exec="
						              << ( cfg.deferredVerifyCrossViewOnExec ? 1 : 0 )
						              << " deferred_verify_cross_view_command=\""
						              << cfg.deferredVerifyCrossViewCommand << "\""
						              << " deferred_verify_cross_view_command_unknown=\""
						              << cfg.deferredVerifyCrossViewCommandUnknown << "\""
						              << " deferred_verify_cross_view_command_hot_read=\""
						              << cfg.deferredVerifyCrossViewCommandHotRead << "\""
						              << " deferred_verify_cross_view_command_hot_write=\""
						              << cfg.deferredVerifyCrossViewCommandHotWrite << "\""
						              << " deferred_verify_cross_view_command_hot_exec=\""
						              << cfg.deferredVerifyCrossViewCommandHotExec << "\""
						              << " deferred_verify_issued="
						              << deferredVerifyIssued_.load( std::memory_order_relaxed )
						              << " deferred_verify_suppressed="
						              << deferredVerifySuppressed_.load( std::memory_order_relaxed )
						              << " deferred_verify_filtered="
						              << deferredVerifyFiltered_.load( std::memory_order_relaxed )
						              << " deferred_verify_rate_keys=" << std::dec << rateKeys
						              << " deferred_verify_family_mode_overrides=" << std::dec
						              << familyModeOverrides
						              << " deferred_verify_family_cmd_overrides=" << std::dec
						              << familyCmdOverrides
						              << " deferred_verify_family_cv_cmd_overrides=" << std::dec
						              << familyCvCmdOverrides
						              << " deferred_verify_family_lifecycle_cmd_overrides=" << std::dec
						              << familyLifecycleCmdOverrides
						              << " deferred_verify_family_policies=" << std::dec
						              << familyPolicies
						              << " deferred_verify_family_hints=" << std::dec
						              << familyHints
						              << " deferred_verify_hint_lookups=" << std::dec
						              << deferredVerifyHintLookups_.load( std::memory_order_relaxed )
						              << " deferred_verify_hint_hits=" << std::dec
						              << deferredVerifyHintHits_.load( std::memory_order_relaxed )
						              << " deferred_verify_hint_misses=" << std::dec
						              << deferredVerifyHintMisses_.load( std::memory_order_relaxed )
						              << " deferred_verify_hint_promotions=" << std::dec
						              << deferredVerifyHintPromotions_.load( std::memory_order_relaxed )
						              << " deferred_verify_hint_pruned_expired=" << std::dec
						              << deferredVerifyHintPrunedExpired_.load( std::memory_order_relaxed )
						              << " deferred_verify_hint_pruned_capacity=" << std::dec
						              << deferredVerifyHintPrunedCapacity_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_modes=" << std::dec << lifecycleModes
						              << " hook_lifecycle_explicit_families=" << std::dec
						              << lifecycleExplicitFamilies
						              << " hook_lifecycle_one_shot_triggered=" << std::dec
						              << lifecycleOneShotTriggered
						              << " hook_lifecycle_one_shot_anchor_triggered=" << std::dec
						              << lifecycleOneShotAnchorTriggered
						              << " hook_lifecycle_registered_keys=" << std::dec
						              << lifecycleConsistency.activeKeys
						              << " hook_lifecycle_registered_refs=" << std::dec
						              << lifecycleConsistency.activeRefs
						              << " hook_lifecycle_registered_mode_drift=" << std::dec
						              << lifecycleConsistency.modeDriftKeys
						              << " hook_lifecycle_apply_actions=" << std::dec
						              << hookLifecycleApplyActions_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_apply_errors=" << std::dec
						              << hookLifecycleApplyErrors_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_resync_actions=" << std::dec
						              << hookLifecycleResyncActions_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_resync_errors=" << std::dec
						              << hookLifecycleResyncErrors_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_resync_skipped=" << std::dec
						              << hookLifecycleResyncSkipped_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_one_shot_triggers=" << std::dec
						              << hookLifecycleOneShotTriggers_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_one_shot_actions=" << std::dec
						              << hookLifecycleOneShotActions_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_periodic_suppressed=" << std::dec
						              << hookLifecyclePeriodicSuppressed_.load( std::memory_order_relaxed )
						              << " hook_lifecycle_strict_suppressed=" << std::dec
						              << hookLifecycleStrictSuppressed_.load( std::memory_order_relaxed )
						              << std::flush;
					} else if ( command == "ept_opt_validate" || command == "ept_opt_validate_compact" ||
					            command.rfind( "ept_opt_validate_compact ", 0 ) == 0 ) {
						bool compact = false;
						size_t compactTopN = 5U;
						if ( command == "ept_opt_validate_compact" ||
						     command.rfind( "ept_opt_validate_compact ", 0 ) == 0 )
						{
							compact = true;
							if ( command.rfind( "ept_opt_validate_compact ", 0 ) == 0 ) {
								std::string value =
								    command.substr( std::string( "ept_opt_validate_compact " ).size() );
								trim( value );
								uint32_t parsedTopN = 0;
								if ( !value.empty() ) {
									if ( !parseU32Word( value, parsedTopN ) || parsedTopN == 0U ) {
										bdvmi::logger << bdvmi::WARNING
										              << "Usage: ept_opt_validate_compact [top_n>0]"
										              << std::flush;
										continue;
									}
									compactTopN = parsedTopN;
								}
							}
						}
						const HookLifecycleConsistencySnapshot lifecycleConsistency =
						    collectHookLifecycleConsistency();

						bdvmi::logger << ( lifecycleConsistency.modeDriftKeys == 0U ? bdvmi::INFO
						                                                          : bdvmi::WARNING )
						              << "BDINT [ept-opt] validate:"
						              << " ok=" << std::dec
						              << ( lifecycleConsistency.modeDriftKeys == 0U ? 1 : 0 )
						              << " active_keys=" << std::dec << lifecycleConsistency.activeKeys
						              << " active_refs=" << std::dec << lifecycleConsistency.activeRefs
						              << " mode_drift_keys=" << std::dec
						              << lifecycleConsistency.modeDriftKeys
						              << " compact=" << std::dec << ( compact ? 1 : 0 )
						              << std::flush;

						if ( !lifecycleConsistency.modeDriftByFamily.empty() ) {
							std::vector<std::pair<uint32_t, size_t>> driftList;
							driftList.reserve( lifecycleConsistency.modeDriftByFamily.size() );
							for ( const auto &it : lifecycleConsistency.modeDriftByFamily )
								driftList.emplace_back( it.first, it.second );

							if ( compact ) {
								std::sort(
								    driftList.begin(), driftList.end(),
								    []( const auto &a, const auto &b ) {
									    if ( a.second != b.second )
										    return a.second > b.second;
									    return a.first < b.first;
								    } );
							} else {
								std::sort(
								    driftList.begin(), driftList.end(),
								    []( const auto &a, const auto &b ) { return a.first < b.first; } );
							}

							size_t emitted = 0;
							const size_t maxLines = compact ? compactTopN : driftList.size();
							for ( const auto &it : driftList ) {
								if ( emitted >= maxLines )
									break;
								bdvmi::logger << bdvmi::WARNING
								              << "BDINT [ept-opt] validate drift family=" << std::dec << it.first
								              << " mode_drift_keys=" << std::dec << it.second
								              << std::flush;
								++emitted;
							}

							if ( compact && driftList.size() > emitted ) {
								bdvmi::logger << bdvmi::WARNING
								              << "BDINT [ept-opt] validate drift remaining_families="
								              << std::dec << ( driftList.size() - emitted )
								              << std::flush;
							}
						}
					} else if ( command == "ept_opt_family_list" ) {
						HvmiSettings::EptOptConfig                                   cfg;
						std::unordered_map<uint32_t, std::string>                  modeOverrides;
						std::unordered_map<uint32_t, std::string>                  commandOverrides;
						std::unordered_map<uint32_t, std::string>                  cvCommandOverrides;
						std::unordered_map<uint32_t, std::string>                  lifecycleCommandOverrides;
						std::unordered_map<uint32_t, uint8_t>                      lifecycleModes;
						std::unordered_set<uint32_t>                               explicitLifecycleFamilies;
						std::unordered_set<uint32_t>                               oneShotTriggered;
						HookLifecycleConsistencySnapshot                            lifecycleConsistency;

						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							cfg = settings_.eptOpt_;
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							modeOverrides = deferredVerifyFamilyModeOverrides_;
							commandOverrides = deferredVerifyFamilyCommandOverrides_;
							cvCommandOverrides = deferredVerifyFamilyCrossViewCommandOverrides_;
							lifecycleCommandOverrides = deferredVerifyFamilyLifecycleCommandOverrides_;
						}
						{
							std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
							lifecycleModes = hookLifecycleEffectiveModeByFamily_;
							explicitLifecycleFamilies = hookLifecycleExplicitFamilies_;
							oneShotTriggered = hookLifecycleOneShotTriggeredFamilies_;
						}
						lifecycleConsistency = collectHookLifecycleConsistency();

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt] family list: config_entries="
						              << std::dec << cfg.deferredVerifyFamilies.size()
						              << " runtime_mode_overrides=" << modeOverrides.size()
						              << " runtime_command_overrides=" << commandOverrides.size()
						              << " runtime_cv_command_overrides=" << cvCommandOverrides.size()
						              << " runtime_lifecycle_command_overrides=" << lifecycleCommandOverrides.size()
						              << " lifecycle_modes=" << lifecycleModes.size()
						              << " lifecycle_explicit_families=" << explicitLifecycleFamilies.size()
						              << " one_shot_triggered=" << oneShotTriggered.size()
						              << " registered_keys=" << lifecycleConsistency.activeKeys
						              << " registered_refs=" << lifecycleConsistency.activeRefs
						              << " registered_mode_drift_keys=" << lifecycleConsistency.modeDriftKeys
						              << std::flush;

						static const uint32_t kKnownFamilies[] = {
							eptOptFamilyUnknown,
							eptOptFamilyInlineExec,
							eptOptFamilyStaticWriteAnchors,
							eptOptFamilyGenericWrite,
							eptOptFamilyGenericRead,
							eptOptFamilyInternalGuard,
							eptOptFamilyProcessExecMonitor,
							eptOptFamilyRuntimeWriteAnchors,
						};
						std::unordered_set<uint32_t> listedFamilies;
						for ( uint32_t family : kKnownFamilies )
							listedFamilies.insert( family );

						for ( uint32_t family : kKnownFamilies ) {
							HookLifecycleMode effective = defaultHookLifecycleModeForFamily( family );
							const auto itLifecycle = lifecycleModes.find( family );
							if ( itLifecycle != lifecycleModes.end() )
								effective = static_cast<HookLifecycleMode>( itLifecycle->second );
							size_t activeKeys = 0;
							uint64_t activeRefs = 0;
							size_t driftKeys = 0;
							const auto itRegs = lifecycleConsistency.regsByFamily.find( family );
							if ( itRegs != lifecycleConsistency.regsByFamily.end() ) {
								activeKeys = itRegs->second.keys;
								activeRefs = itRegs->second.refs;
								driftKeys = itRegs->second.driftKeys;
							}

							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt] family effective id=" << std::dec << family
							              << " lifecycle_mode=\"" << hookLifecycleModeToString( effective ) << "\""
							              << " lifecycle_explicit="
							              << ( explicitLifecycleFamilies.find( family ) != explicitLifecycleFamilies.end() ? 1 : 0 )
							              << " one_shot_triggered="
							              << ( oneShotTriggered.find( family ) != oneShotTriggered.end() ? 1 : 0 )
							              << " active_reg_keys=" << std::dec << activeKeys
							              << " active_reg_refs=" << std::dec << activeRefs
							              << " mode_drift_keys=" << std::dec << driftKeys
							              << std::flush;
						}

						auto printEffectiveFamily = [&]( uint32_t family ) {
							HookLifecycleMode effective = defaultHookLifecycleModeForFamily( family );
							const auto itLifecycle = lifecycleModes.find( family );
							if ( itLifecycle != lifecycleModes.end() )
								effective = static_cast<HookLifecycleMode>( itLifecycle->second );
							size_t activeKeys = 0;
							uint64_t activeRefs = 0;
							size_t driftKeys = 0;
							const auto itRegs = lifecycleConsistency.regsByFamily.find( family );
							if ( itRegs != lifecycleConsistency.regsByFamily.end() ) {
								activeKeys = itRegs->second.keys;
								activeRefs = itRegs->second.refs;
								driftKeys = itRegs->second.driftKeys;
							}

							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt] family effective id=" << std::dec << family
							              << " lifecycle_mode=\"" << hookLifecycleModeToString( effective ) << "\""
							              << " lifecycle_explicit="
							              << ( explicitLifecycleFamilies.find( family ) != explicitLifecycleFamilies.end() ? 1 : 0 )
							              << " one_shot_triggered="
							              << ( oneShotTriggered.find( family ) != oneShotTriggered.end() ? 1 : 0 )
							              << " active_reg_keys=" << std::dec << activeKeys
							              << " active_reg_refs=" << std::dec << activeRefs
							              << " mode_drift_keys=" << std::dec << driftKeys
							              << std::flush;
						};

						for ( const auto &it : lifecycleModes ) {
							if ( listedFamilies.insert( it.first ).second )
								printEffectiveFamily( it.first );
						}
						for ( const auto &it : modeOverrides ) {
							if ( listedFamilies.insert( it.first ).second )
								printEffectiveFamily( it.first );
						}
						for ( const auto &it : commandOverrides ) {
							if ( listedFamilies.insert( it.first ).second )
								printEffectiveFamily( it.first );
						}
						for ( const auto &it : cvCommandOverrides ) {
							if ( listedFamilies.insert( it.first ).second )
								printEffectiveFamily( it.first );
						}
						for ( const auto &it : lifecycleCommandOverrides ) {
							if ( listedFamilies.insert( it.first ).second )
								printEffectiveFamily( it.first );
						}
						for ( const auto &policy : cfg.deferredVerifyFamilies ) {
							if ( listedFamilies.insert( policy.id ).second )
								printEffectiveFamily( policy.id );
						}
						for ( const auto &it : lifecycleConsistency.regsByFamily ) {
							if ( listedFamilies.insert( it.first ).second )
								printEffectiveFamily( it.first );
						}

						for ( const auto &policy : cfg.deferredVerifyFamilies ) {
							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt] family config id=" << std::dec << policy.id
							              << " mode=\"" << policy.mode
							              << "\" command=\"" << policy.command
							              << "\" cross_view_command=\"" << policy.crossViewCommand
							              << "\" lifecycle_command=\"" << policy.lifecycleCommand << "\""
							              << std::flush;
						}

						for ( const auto &it : modeOverrides ) {
							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt] family runtime mode override id="
							              << std::dec << it.first << " mode=\"" << it.second << "\""
							              << std::flush;
						}

						for ( const auto &it : commandOverrides ) {
							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt] family runtime command override id="
							              << std::dec << it.first << " command=\"" << it.second << "\""
							              << std::flush;
						}

						for ( const auto &it : cvCommandOverrides ) {
							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt] family runtime cross-view command override id="
							              << std::dec << it.first << " command=\"" << it.second << "\""
							              << std::flush;
						}

						for ( const auto &it : lifecycleCommandOverrides ) {
							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt] family runtime lifecycle command override id="
							              << std::dec << it.first << " command=\"" << it.second << "\""
							              << std::flush;
						}
					} else if ( command.rfind( "ept_opt_enable ", 0 ) == 0 ) {
						std::string value = command.substr( std::string( "ept_opt_enable " ).size() );
						trim( value );

						bool enable = false;
						if ( !parseBoolWord( value, enable ) ) {
							bdvmi::logger << bdvmi::WARNING
							              << "Usage: ept_opt_enable <on|off|1|0>"
							              << std::flush;
							continue;
						}

						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							settings_.eptOpt_.enable = enable;
							// OPEN/REARM requires telemetry; keep this auto-enabled when EPT opt is enabled.
							if ( enable )
								settings_.eptOpt_.telemetry = true;
							applyEptOptRuntimeEnv( settings_.eptOpt_ );
						}

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: libbdvmi ept-opt "
						              << ( enable ? "enabled" : "disabled" )
						              << " (runtime env updated; takes effect without domain restart)"
						              << std::flush;
						applyHookLifecyclePolicies();
						if ( enable )
							rebuildDeferredVerifyFamilyHintsFromRegistrations( false );
					} else if ( command.rfind( "ept_opt_set ", 0 ) == 0 ) {
						std::string args = command.substr( std::string( "ept_opt_set " ).size() );
						trim( args );

						const size_t split = args.find( ' ' );
						if ( split == std::string::npos ) {
							bdvmi::logger << bdvmi::WARNING
							              << "Usage: ept_opt_set <key> <value>"
							              << std::flush;
							continue;
						}

						std::string key = args.substr( 0, split );
						std::string value = args.substr( split + 1 );
						trim( key );
						trim( value );

						bool                        updated = false;
						bool                        libbdvmiFieldUpdated = false;
						HvmiSettings::EptOptConfig  cfgSnapshot;

						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							auto &cfg = settings_.eptOpt_;

							auto setBool = [&]( bool &field, bool libbdvmiField ) {
								bool parsed = false;
								if ( !parseBoolWord( value, parsed ) )
									return false;

								field = parsed;
								updated = true;
								libbdvmiFieldUpdated = libbdvmiFieldUpdated || libbdvmiField;
								return true;
							};

							auto setU32 = [&]( uint32_t &field, bool libbdvmiField ) {
								uint32_t parsed = 0;
								if ( !parseU32Word( value, parsed ) )
									return false;

								field = parsed;
								updated = true;
								libbdvmiFieldUpdated = libbdvmiFieldUpdated || libbdvmiField;
								return true;
							};

							if ( key == "telemetry" ) {
								(void)setBool( cfg.telemetry, true );
							} else if ( key == "enable" ) {
								if ( setBool( cfg.enable, true ) && cfg.enable )
									cfg.telemetry = true;
							} else if ( key == "dump" ) {
								(void)setBool( cfg.dump, true );
							} else if ( key == "open_window_ms" ) {
								(void)setU32( cfg.openWindowMs, true );
							} else if ( key == "hot_exec_window_ms" ) {
								(void)setU32( cfg.hotExecWindowMs, true );
							} else if ( key == "hot_write_window_ms" ) {
								(void)setU32( cfg.hotWriteWindowMs, true );
							} else if ( key == "hot_read_window_ms" ) {
								(void)setU32( cfg.hotReadWindowMs, true );
							} else if ( key == "cooldown_ms" ) {
								(void)setU32( cfg.cooldownMs, true );
							} else if ( key == "hot_gfn_threshold" ) {
								(void)setU32( cfg.hotGfnThreshold, true );
							} else if ( key == "hot_gfn_emergency" ) {
								(void)setU32( cfg.hotGfnEmergency, true );
							} else if ( key == "budget_ms_per_tick" ) {
								(void)setU32( cfg.budgetMsPerTick, true );
							} else if ( key == "max_items_per_tick" ) {
								(void)setU32( cfg.maxItemsPerTick, true );
							} else if ( key == "topk" ) {
								(void)setU32( cfg.topK, true );
							} else if ( key == "max_pages" ) {
								(void)setU32( cfg.maxPages, true );
							} else if ( key == "sliding_window_ms" ) {
								(void)setU32( cfg.slidingWindowMs, true );
							} else if ( key == "auto_open_exec" ) {
								(void)setBool( cfg.autoOpenExec, true );
							} else if ( key == "auto_open_write" ) {
								(void)setBool( cfg.autoOpenWrite, true );
							} else if ( key == "auto_open_read" ) {
								(void)setBool( cfg.autoOpenRead, true );
							} else if ( key == "deferred_verify_enable" ) {
								(void)setBool( cfg.deferredVerifyEnable, false );
							} else if ( key == "deferred_verify_run_cross_view" ) {
								(void)setBool( cfg.deferredVerifyRunCrossView, false );
							} else if ( key == "deferred_verify_min_interval_ms" ) {
								(void)setU32( cfg.deferredVerifyMinIntervalMs, false );
							} else if ( key == "deferred_verify_command" ) {
								cfg.deferredVerifyCommand = value;
								updated = true;
							} else if ( key == "deferred_verify_command_read" ) {
								cfg.deferredVerifyCommandRead = value;
								updated = true;
							} else if ( key == "deferred_verify_command_write" ) {
								cfg.deferredVerifyCommandWrite = value;
								updated = true;
							} else if ( key == "deferred_verify_command_exec" ) {
								cfg.deferredVerifyCommandExec = value;
								updated = true;
							} else if ( key == "deferred_verify_command_unknown" ) {
								cfg.deferredVerifyCommandUnknown = value;
								updated = true;
							} else if ( key == "deferred_verify_command_hot_read" ) {
								cfg.deferredVerifyCommandHotRead = value;
								updated = true;
							} else if ( key == "deferred_verify_command_hot_write" ) {
								cfg.deferredVerifyCommandHotWrite = value;
								updated = true;
							} else if ( key == "deferred_verify_command_hot_exec" ) {
								cfg.deferredVerifyCommandHotExec = value;
								updated = true;
							} else if ( key == "deferred_verify_mode_default" ) {
								DeferredVerifyMode parsedMode = DeferredVerifyMode::Deferred;
								if ( parseDeferredVerifyModeWord( value, parsedMode ) ) {
									cfg.deferredVerifyModeDefault = value;
									updated = true;
								}
							} else if ( key == "deferred_verify_mode_unknown" ) {
								DeferredVerifyMode parsedMode = DeferredVerifyMode::Deferred;
								if ( parseDeferredVerifyModeWord( value, parsedMode ) ) {
									cfg.deferredVerifyModeUnknown = value;
									updated = true;
								}
							} else if ( key == "deferred_verify_mode_hot_read" ) {
								DeferredVerifyMode parsedMode = DeferredVerifyMode::Deferred;
								if ( parseDeferredVerifyModeWord( value, parsedMode ) ) {
									cfg.deferredVerifyModeHotRead = value;
									updated = true;
								}
							} else if ( key == "deferred_verify_mode_hot_write" ) {
								DeferredVerifyMode parsedMode = DeferredVerifyMode::Deferred;
								if ( parseDeferredVerifyModeWord( value, parsedMode ) ) {
									cfg.deferredVerifyModeHotWrite = value;
									updated = true;
								}
							} else if ( key == "deferred_verify_mode_hot_exec" ) {
								DeferredVerifyMode parsedMode = DeferredVerifyMode::Deferred;
								if ( parseDeferredVerifyModeWord( value, parsedMode ) ) {
									cfg.deferredVerifyModeHotExec = value;
									updated = true;
								}
							} else if ( key == "deferred_verify_on_read" ) {
								(void)setBool( cfg.deferredVerifyOnRead, false );
							} else if ( key == "deferred_verify_on_write" ) {
								(void)setBool( cfg.deferredVerifyOnWrite, false );
							} else if ( key == "deferred_verify_on_exec" ) {
								(void)setBool( cfg.deferredVerifyOnExec, false );
							} else if ( key == "deferred_verify_cross_view_command" ) {
								cfg.deferredVerifyCrossViewCommand = value;
								updated = true;
							} else if ( key == "deferred_verify_cross_view_command_unknown" ) {
								cfg.deferredVerifyCrossViewCommandUnknown = value;
								updated = true;
							} else if ( key == "deferred_verify_cross_view_command_hot_read" ) {
								cfg.deferredVerifyCrossViewCommandHotRead = value;
								updated = true;
							} else if ( key == "deferred_verify_cross_view_command_hot_write" ) {
								cfg.deferredVerifyCrossViewCommandHotWrite = value;
								updated = true;
							} else if ( key == "deferred_verify_cross_view_command_hot_exec" ) {
								cfg.deferredVerifyCrossViewCommandHotExec = value;
								updated = true;
							} else if ( key == "deferred_verify_cross_view_on_read" ) {
								(void)setBool( cfg.deferredVerifyCrossViewOnRead, false );
							} else if ( key == "deferred_verify_cross_view_on_write" ) {
								(void)setBool( cfg.deferredVerifyCrossViewOnWrite, false );
							} else if ( key == "deferred_verify_cross_view_on_exec" ) {
								(void)setBool( cfg.deferredVerifyCrossViewOnExec, false );
							}

							cfgSnapshot = cfg;
						}

						if ( !updated ) {
							bdvmi::logger << bdvmi::WARNING
							              << "BDINT [ept-opt]: invalid key/value for ept_opt_set: key='"
							              << key << "' value='" << value << "'"
							              << std::flush;
							continue;
						}

						if ( libbdvmiFieldUpdated )
							applyEptOptRuntimeEnv( cfgSnapshot );

						if ( key == "deferred_verify_enable" && cfgSnapshot.deferredVerifyEnable )
							rebuildDeferredVerifyFamilyHintsFromRegistrations( false );

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: set " << key << "=" << value
						              << ( libbdvmiFieldUpdated
						                       ? " (runtime env updated; effective without domain restart)"
						                       : " (effective immediately)" )
						              << std::flush;
					} else if ( command.rfind( "ept_opt_family_set_mode ", 0 ) == 0 ) {
						std::string args = command.substr( std::string( "ept_opt_family_set_mode " ).size() );
						trim( args );

						const size_t split = args.find( ' ' );
						if ( split == std::string::npos ) {
							bdvmi::logger << bdvmi::WARNING
							              << "Usage: ept_opt_family_set_mode <family_id> "
							                 "<strict|one_shot|deferred_verify|periodic_only|off|deferred|force|->"
							              << std::flush;
							continue;
						}

						std::string familyWord = args.substr( 0, split );
						std::string modeWord = args.substr( split + 1 );
						trim( familyWord );
						trim( modeWord );

						uint32_t family = 0;
						if ( !parseU32Word( familyWord, family ) ) {
							bdvmi::logger << bdvmi::WARNING
							              << "BDINT [ept-opt]: invalid family_id for ept_opt_family_set_mode"
							              << std::flush;
							continue;
						}

						if ( modeWord == "-" ) {
							{
								std::lock_guard<std::mutex> guard( settings_.mutex_ );
								auto *policy = findDeferredVerifyFamilyPolicyMutable( settings_.eptOpt_, family );
								if ( policy ) {
									policy->mode.clear();
									compactDeferredVerifyFamilyPolicies( settings_.eptOpt_ );
								}
							}
							{
								std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
								deferredVerifyFamilyModeOverrides_.erase( family );
							}
							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt]: cleared family mode override/policy for family="
							              << std::dec << family << std::flush;
							applyHookLifecyclePolicies();
							continue;
						}

						std::string normalizedMode = modeWord;
						HookLifecycleMode parsedLifecycle = HookLifecycleMode::DeferredVerify;
						if ( parseHookLifecycleModeWord( modeWord, parsedLifecycle ) ) {
							normalizedMode = hookLifecycleModeToString( parsedLifecycle );
						} else {
							DeferredVerifyMode parsedMode = DeferredVerifyMode::Deferred;
							if ( !parseDeferredVerifyModeWord( modeWord, parsedMode ) ) {
								bdvmi::logger << bdvmi::WARNING
								              << "BDINT [ept-opt]: invalid mode for ept_opt_family_set_mode"
								              << std::flush;
								continue;
							}
							normalizedMode = deferredVerifyModeToString( parsedMode );
						}

						if ( normalizedMode.empty() ) {
							bdvmi::logger << bdvmi::WARNING
							              << "BDINT [ept-opt]: invalid mode for ept_opt_family_set_mode"
							              << std::flush;
							continue;
						}

						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							auto &policy = ensureDeferredVerifyFamilyPolicy( settings_.eptOpt_, family );
							policy.mode = normalizedMode;
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							deferredVerifyFamilyModeOverrides_[family] = normalizedMode;
						}

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: set family mode override family="
						              << std::dec << family << " mode="
						              << normalizedMode << std::flush;
						applyHookLifecyclePolicies();
					} else if ( command.rfind( "ept_opt_family_set_command ", 0 ) == 0 ) {
						std::string args = command.substr( std::string( "ept_opt_family_set_command " ).size() );
						trim( args );

						const size_t split = args.find( ' ' );
						if ( split == std::string::npos ) {
							bdvmi::logger << bdvmi::WARNING
							              << "Usage: ept_opt_family_set_command <family_id> <command|->"
							              << std::flush;
							continue;
						}

						std::string familyWord = args.substr( 0, split );
						std::string cmdWord = args.substr( split + 1 );
						trim( familyWord );
						trim( cmdWord );

						uint32_t family = 0;
						if ( !parseU32Word( familyWord, family ) ) {
							bdvmi::logger << bdvmi::WARNING
							              << "BDINT [ept-opt]: invalid family_id for ept_opt_family_set_command"
							              << std::flush;
							continue;
						}

						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							if ( cmdWord == "-" ) {
								auto *policy = findDeferredVerifyFamilyPolicyMutable( settings_.eptOpt_, family );
								if ( policy ) {
									policy->command.clear();
									compactDeferredVerifyFamilyPolicies( settings_.eptOpt_ );
								}
							} else {
								auto &policy = ensureDeferredVerifyFamilyPolicy( settings_.eptOpt_, family );
								policy.command = cmdWord;
							}
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							if ( cmdWord == "-" )
								deferredVerifyFamilyCommandOverrides_.erase( family );
							else
								deferredVerifyFamilyCommandOverrides_[family] = cmdWord;
						}

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: "
						              << ( cmdWord == "-" ? "cleared" : "set" )
						              << " family deferred command override family="
						              << std::dec << family
						              << ( cmdWord == "-" ? "" : ( " cmd=\"" + cmdWord + "\"" ) )
						              << std::flush;
					} else if ( command.rfind( "ept_opt_family_set_lifecycle_command ", 0 ) == 0 ) {
						std::string args =
						    command.substr( std::string( "ept_opt_family_set_lifecycle_command " ).size() );
						trim( args );

						const size_t split = args.find( ' ' );
						if ( split == std::string::npos ) {
							bdvmi::logger << bdvmi::WARNING
							              << "Usage: ept_opt_family_set_lifecycle_command <family_id> <command_spec|->"
							              << std::flush;
							continue;
						}

						std::string familyWord = args.substr( 0, split );
						std::string cmdWord = args.substr( split + 1 );
						trim( familyWord );
						trim( cmdWord );

						uint32_t family = 0;
						if ( !parseU32Word( familyWord, family ) ) {
							bdvmi::logger << bdvmi::WARNING
							              << "BDINT [ept-opt]: invalid family_id for ept_opt_family_set_lifecycle_command"
							              << std::flush;
							continue;
						}

						if ( cmdWord != "-" ) {
							HookLifecycleCommands parsed;
							if ( !parseHookLifecycleCommandSpec( cmdWord, parsed ) ) {
								bdvmi::logger << bdvmi::WARNING
								              << "BDINT [ept-opt]: invalid lifecycle command spec; "
								                 "expected '<enable>|<disable>', '<enable>=><disable>', "
								                 "'{state}' template, 'enable:<cmd>' or 'disable:<cmd>'"
								              << std::flush;
								continue;
							}
						}

						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							if ( cmdWord == "-" ) {
								auto *policy = findDeferredVerifyFamilyPolicyMutable( settings_.eptOpt_, family );
								if ( policy ) {
									policy->lifecycleCommand.clear();
									compactDeferredVerifyFamilyPolicies( settings_.eptOpt_ );
								}
							} else {
								auto &policy = ensureDeferredVerifyFamilyPolicy( settings_.eptOpt_, family );
								policy.lifecycleCommand = cmdWord;
							}
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							if ( cmdWord == "-" )
								deferredVerifyFamilyLifecycleCommandOverrides_.erase( family );
							else
								deferredVerifyFamilyLifecycleCommandOverrides_[family] = cmdWord;
						}

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: "
						              << ( cmdWord == "-" ? "cleared" : "set" )
						              << " family lifecycle command override family="
						              << std::dec << family
						              << ( cmdWord == "-" ? "" : ( " cmd=\"" + cmdWord + "\"" ) )
						              << std::flush;
						applyHookLifecyclePolicies();
					} else if ( command.rfind( "ept_opt_family_set_cross_view_command ", 0 ) == 0 ) {
						std::string args =
						    command.substr( std::string( "ept_opt_family_set_cross_view_command " ).size() );
						trim( args );

						const size_t split = args.find( ' ' );
						if ( split == std::string::npos ) {
							bdvmi::logger << bdvmi::WARNING
							              << "Usage: ept_opt_family_set_cross_view_command <family_id> <command|->"
							              << std::flush;
							continue;
						}

						std::string familyWord = args.substr( 0, split );
						std::string cmdWord = args.substr( split + 1 );
						trim( familyWord );
						trim( cmdWord );

						uint32_t family = 0;
						if ( !parseU32Word( familyWord, family ) ) {
							bdvmi::logger << bdvmi::WARNING
							              << "BDINT [ept-opt]: invalid family_id for ept_opt_family_set_cross_view_command"
							              << std::flush;
							continue;
						}

						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							if ( cmdWord == "-" ) {
								auto *policy = findDeferredVerifyFamilyPolicyMutable( settings_.eptOpt_, family );
								if ( policy ) {
									policy->crossViewCommand.clear();
									compactDeferredVerifyFamilyPolicies( settings_.eptOpt_ );
								}
							} else {
								auto &policy = ensureDeferredVerifyFamilyPolicy( settings_.eptOpt_, family );
								policy.crossViewCommand = cmdWord;
							}
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							if ( cmdWord == "-" )
								deferredVerifyFamilyCrossViewCommandOverrides_.erase( family );
							else
								deferredVerifyFamilyCrossViewCommandOverrides_[family] = cmdWord;
						}

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: "
						              << ( cmdWord == "-" ? "cleared" : "set" )
						              << " family cross-view command override family="
						              << std::dec << family
						              << ( cmdWord == "-" ? "" : ( " cmd=\"" + cmdWord + "\"" ) )
						              << std::flush;
					} else if ( command == "ept_opt_family_clear" ) {
						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							settings_.eptOpt_.deferredVerifyFamilies.clear();
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							deferredVerifyFamilyModeOverrides_.clear();
							deferredVerifyFamilyCommandOverrides_.clear();
							deferredVerifyFamilyCrossViewCommandOverrides_.clear();
							deferredVerifyFamilyLifecycleCommandOverrides_.clear();
							deferredVerifyFamilyHintsByGfn_.clear();
						}
						{
							std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
							hookLifecycleEffectiveModeByFamily_.clear();
							hookLifecycleExplicitFamilies_.clear();
							hookLifecycleOneShotTriggeredFamilies_.clear();
							hookLifecycleOneShotTriggeredAnchors_.clear();
						}

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: cleared all family policies, overrides and family hints"
						              << std::flush;
						applyHookLifecyclePolicies();
						{
							const HookLifecycleConsistencySnapshot lifecycleConsistency =
							    collectHookLifecycleConsistency();

							bdvmi::logger << bdvmi::INFO
							              << "BDINT [ept-opt]: family_clear post-apply consistency"
							              << " active_keys=" << std::dec << lifecycleConsistency.activeKeys
							              << " active_refs=" << std::dec << lifecycleConsistency.activeRefs
							              << " mode_drift_keys=" << std::dec
							              << lifecycleConsistency.modeDriftKeys
							              << std::flush;
						}
					} else if ( command == "ept_opt_verify_now" ) {
						HvmiSettings::EptOptConfig cfg;
						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							cfg = settings_.eptOpt_;
						}

						std::string primaryCommand = cfg.deferredVerifyCommand;
						if ( primaryCommand.empty() )
							primaryCommand = "!rk_bl_check";

						if ( isGuestWindows() && 0 == primaryCommand.find( "!rk_", 0 ) ) {
							bdvmi::logger << bdvmi::WARNING
							              << "BDINT [ept-opt]: ept_opt_verify_now skipped (Linux RK command on Windows guest)"
							              << std::flush;
							continue;
						}

						const INTSTATUS st = runIntroCommand( primaryCommand );
						if ( INT_SUCCESS( st ) )
							deferredVerifyIssued_.fetch_add( 1, std::memory_order_relaxed );

						if ( cfg.deferredVerifyRunCrossView ) {
							std::string cvCommand = cfg.deferredVerifyCrossViewCommand;
							if ( cvCommand.empty() )
								cvCommand = "!rk_cv_run";

							if ( isGuestWindows() && 0 == cvCommand.find( "!rk_", 0 ) ) {
								bdvmi::logger << bdvmi::WARNING
								              << "BDINT [ept-opt]: ept_opt_verify_now cross-view skipped (Linux RK command on Windows guest)"
								              << std::flush;
								continue;
							}
							(void)runIntroCommand( cvCommand );
						}

						deferredVerifyLastRunMs_.store( monotonicMsNow(), std::memory_order_relaxed );
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: forced deferred verify commands executed"
						              << std::flush;
					} else if ( command == "ept_opt_reset_counters" ) {
						deferredVerifyIssued_.store( 0, std::memory_order_relaxed );
						deferredVerifySuppressed_.store( 0, std::memory_order_relaxed );
						deferredVerifyFiltered_.store( 0, std::memory_order_relaxed );
						deferredVerifyHintLookups_.store( 0, std::memory_order_relaxed );
						deferredVerifyHintHits_.store( 0, std::memory_order_relaxed );
						deferredVerifyHintMisses_.store( 0, std::memory_order_relaxed );
						deferredVerifyHintPromotions_.store( 0, std::memory_order_relaxed );
						deferredVerifyHintPrunedExpired_.store( 0, std::memory_order_relaxed );
						deferredVerifyHintPrunedCapacity_.store( 0, std::memory_order_relaxed );
						hookLifecycleApplyActions_.store( 0, std::memory_order_relaxed );
						hookLifecycleApplyErrors_.store( 0, std::memory_order_relaxed );
						hookLifecycleResyncActions_.store( 0, std::memory_order_relaxed );
						hookLifecycleResyncErrors_.store( 0, std::memory_order_relaxed );
						hookLifecycleResyncSkipped_.store( 0, std::memory_order_relaxed );
						hookLifecycleOneShotTriggers_.store( 0, std::memory_order_relaxed );
						hookLifecycleOneShotActions_.store( 0, std::memory_order_relaxed );
						hookLifecyclePeriodicSuppressed_.store( 0, std::memory_order_relaxed );
						hookLifecycleStrictSuppressed_.store( 0, std::memory_order_relaxed );
						{
							std::lock_guard<std::mutex> lock( deferredVerifyRateMutex_ );
							deferredVerifyLastRunByPage_.clear();
						}
						{
							std::lock_guard<std::mutex> lock( deferredVerifyPolicyMutex_ );
							deferredVerifyFamilyHintsByGfn_.clear();
							deferredVerifyFamilyHintsNextGcMs_ = 0;
						}
						{
							std::lock_guard<std::mutex> lock( hookLifecycleMutex_ );
							hookLifecycleOneShotTriggeredFamilies_.clear();
							hookLifecycleOneShotTriggeredAnchors_.clear();
						}
						bool rebuildHints = false;
						{
							std::lock_guard<std::mutex> guard( settings_.mutex_ );
							rebuildHints = settings_.eptOpt_.enable || settings_.eptOpt_.deferredVerifyEnable;
						}
						if ( rebuildHints )
							rebuildDeferredVerifyFamilyHintsFromRegistrations( false );

						bdvmi::logger << bdvmi::INFO
						              << "BDINT [ept-opt]: deferred verify/hook-lifecycle counters and caches reset"
						              << std::flush;
					} else if ( command == "rk_save_t0" ) {
						// Backward-compatible wrapper: capture a clean T0 baseline and persist it using the
						// new baseline format handled by introcore (!rk_bl_save/!rk_bl_load).
						bdvmi::logger << bdvmi::INFO
						              << "rk_save_t0: capturing T0 baseline and saving it (new format)"
						              << std::flush;
						runIntroCommand( "!rk_bl_capture_t0" );
						runIntroCommand( "!rk_bl_save" );
					} else if ( command == "rk_beh_reload" ) {
						const bool ok = RootkitBehaviorBaseline::instance().reloadPolicy();
						bdvmi::logger << ( ok ? bdvmi::INFO : bdvmi::WARNING )
						              << "BDINT [rootkit-behavior]: policy reload "
						              << ( ok ? "OK" : "FAILED" ) << std::flush;
					} else if ( command == "rk_beh_status" ) {
						const auto st = RootkitBehaviorBaseline::instance().getStatus();
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [rootkit-behavior]: policy_loaded=" << ( st.policyLoaded ? 1 : 0 )
						              << " version=" << std::dec << st.policyVersion
						              << " active_keys=" << std::dec << st.activeKeys
						              << " evicted_keys=" << std::dec << st.evictedKeys
						              << " pending_expired=" << std::dec << st.pendingExpiredKeys
						              << " flush_sec=" << std::dec << st.flushIntervalSec
						              << " max_entries=" << std::dec << st.maxEntries
						              << " policy_path='" << st.policyPath << "'"
						              << " agg_log_path='" << st.aggLogPath << "'"
						              << std::flush;
					} else if ( command == "rk_beh_clear" ) {
						RootkitBehaviorBaseline::instance().clear();
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [rootkit-behavior]: cleared in-memory aggregation state"
						              << std::flush;
					} else if ( command == "rk_beh_flush" ) {
						RootkitBehaviorBaseline::instance().flushAllNow();
						bdvmi::logger << bdvmi::INFO
						              << "BDINT [rootkit-behavior]: flushed all current windows"
						              << std::flush;
					} else if ( command[0] == '!' ) {
						runIntroCommand( command );
					} else {
						bdvmi::logger << bdvmi::WARNING
						              << "Unsupported debug command received: " << command
						              << std::flush;
					}
				}
			}
		}
	}

	close( fd.fd );
	remove( inPipe.c_str() );
}

void IntrocoreManager::cacheRegs( unsigned short vcpu, const bdvmi::Registers &regs )
{
	if ( vcpuRegsCache_.size() <= vcpu )
		vcpuRegsCache_.resize( vcpu + 1 );

	currentCpu_          = vcpu;
	vcpuRegsCache_[vcpu] = std::make_pair( true, regs );
}

void IntrocoreManager::engineScanComplete( void *ctx, void *param, const char *detection, const char *enginesVersion )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( ctx );
	HvmiSettings      localSettings;

	{
		std::lock_guard<std::mutex> guard( pim->settings_.mutex_ );
		localSettings = pim->settings_;
	}

	PENG_NOTIFICATION_HEADER header    = static_cast<PENG_NOTIFICATION_HEADER>( param );
	std::string              eventUUID = pim->generateEventUUID( introEventEnginesDetectionViolation );

	if ( header->Type == introEngineNotificationCodeExecution || header->Type == introEngineNotificationCmdLine ) {
		if ( detection ) {
			snprintf( header->DetectionName, sizeof( header->DetectionName ), "%s", detection );
			snprintf( header->EnginesVersion, sizeof( header->EnginesVersion ), "%s", enginesVersion );
			header->RequestedAction = introGuestNotAllowed;
		} else {
			std::memset( header->DetectionName, 0, sizeof( header->DetectionName ) );
			std::memset( header->EnginesVersion, 0, sizeof( header->EnginesVersion ) );
			header->RequestedAction = introGuestAllowed;
		}

		INTSTATUS                           ret      = INT_STATUS_SUCCESS;
		PFUNC_IntEventEnginesResultCallback callback = pim->enginesResultCallback_;

		if ( callback )
			ret = callback( pim, header );

		if ( !INT_SUCCESS( ret ) )
			bdvmi::logger << bdvmi::WARNING << "the engines result callback has failed: " << std::hex
			              << std::showbase << ret << std::flush;
	}
}

INTSTATUS IntrocoreManager::RegisterEnginesResultCallback( void *                              GuestHandle,
                                                           PFUNC_IntEventEnginesResultCallback Callback )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->enginesResultCallback_ = Callback;

	return INT_STATUS_SUCCESS;
}

INTSTATUS IntrocoreManager::UnregisterEnginesResultCalback( void *GuestHandle )
{
	IntrocoreManager *pim = static_cast<IntrocoreManager *>( GuestHandle );

	if ( !pim )
		return INT_STATUS_UNSUCCESSFUL;

	pim->enginesResultCallback_ = nullptr;

	return INT_STATUS_SUCCESS;
}

void IntrocoreManager::sendGuestHookEvent()
{
	if ( !guestHookEventPending_ || !iface_.GetVersionString )
		return;

	guestHookEventPending_ = false;

	char fullString[256]{};
	char versionString[128]{};

	INTSTATUS ret =
	    iface_.GetVersionString( sizeof( fullString ), sizeof( versionString ), fullString, versionString );
	if ( !INT_SUCCESS( ret ) )
		return;

	DWORD cpuCount = 0;
	ret            = IntQueryGuestInfo( this, IG_QUERY_INFO_CLASS_CPU_COUNT, ( void * )IG_CURRENT_VCPU, &cpuCount,
                                 sizeof( cpuCount ) );
	if ( !INT_SUCCESS( ret ) )
		return;

	QWORD maxGpfn = 0;
	ret           = IntQueryGuestInfo( this, IG_QUERY_INFO_CLASS_MAX_GPFN, ( void * )IG_CURRENT_VCPU, &maxGpfn,
                                 sizeof( maxGpfn ) );
	if ( !INT_SUCCESS( ret ) )
		return;
}
