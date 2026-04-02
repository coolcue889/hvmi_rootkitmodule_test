// Copyright (c) 2025 Bitdefender SRL, All rights reserved.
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

#ifndef __XEN_PUBLIC_VM_EVENT_V7_H_INCLUDED__
#define __XEN_PUBLIC_VM_EVENT_V7_H_INCLUDED__

#ifdef __cplusplus
extern "C" {
#endif

// Xen's public vm_event.h only exposes the ring/request/response types when
// building Xen tools (or Xen itself). libbdvmi is a Xen tool, so force-enable
// the guard regardless of compilation unit flags.
#ifndef __XEN_TOOLS__
#define __XEN_TOOLS__ 1
#define __BDVMI_DEFINED_XEN_TOOLS__ 1
#endif

#include <xen/vm_event.h>

#ifdef __BDVMI_DEFINED_XEN_TOOLS__
#undef __XEN_TOOLS__
#undef __BDVMI_DEFINED_XEN_TOOLS__
#endif

typedef vm_event_request_t vm_event_request_v7_t;
typedef vm_event_response_t vm_event_response_v7_t;

DEFINE_RING_TYPES( vm_event_v7, vm_event_request_v7_t, vm_event_response_v7_t );

#ifdef __cplusplus
}
#endif

#endif // __XEN_PUBLIC_VM_EVENT_V7_H_INCLUDED__
