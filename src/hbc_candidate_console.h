/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef HBC_CANDIDATE_CONSOLE_H
#define HBC_CANDIDATE_CONSOLE_H
#include "hbc_candidate_export.h"
#include "hbc_range.h"

static int hbc_dump_scope(int pid) {
    uint32_t handle=0;
    return anchor_last_graph.valid && anchor_last_graph.pid==pid && find_shellui()==pid &&
        !kernel_dynlib_handle(pid,"libhermes-0.11.sprx",&handle) &&
        (uintptr_t)kernel_dynlib_mapbase_addr(pid,handle)==anchor_last_graph.image;
}
#endif
