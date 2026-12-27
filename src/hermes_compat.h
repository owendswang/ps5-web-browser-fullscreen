/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef FULLSCREEN_HERMES_COMPAT_H
#define FULLSCREEN_HERMES_COMPAT_H
#include "hermes_anchor.h"
#include "diagnostic_events.h"
#include "hbc_range.h"

/* The archived 13.60 library has two adjacent BCProvider tables with the
 * default empty getRawBuffer(). Only consider these after identifying the
 * ordinary file provider. Verify the ABI and the actual return instructions
 * without calling any method. Unknown tables must still stop the walk. */
static inline int hermes_nonfile(struct ha_reader *r,const struct ha_layout *l,uintptr_t table) {
    if(table!=l->vtable+0xb0 && table!=l->vtable+0x160)return 0;
    r->walk_stage="nonfile provider layout";
    if(l->modules!=0x23f0 || l->runtime!=0x10 || l->provider!=0x50 ||
       l->raw.object!=0x118 || l->raw.data!=0x120 || l->raw.size!=0x10 ||
       l->registry_slot!=r->image_base+0x27ad18 || l->vtable!=r->image_base+0x2734a0)return 0;
    uintptr_t methods[20],getter;
    uint8_t raw[32],empty[5],ret;
    struct ha_raw fields;
    r->walk_stage="file slot 19 getter read";
    if(ha_read(r,l->vtable+19*8,&getter,8) || !ha_image(r,getter,sizeof(raw)) ||
       ha_read(r,getter,raw,sizeof(raw)))return 0;
    r->walk_stage="file slot 19 getter mismatch";
    if(ha_raw_anchor(raw,sizeof(raw),&fields) || fields.object!=l->raw.object ||
       fields.data!=l->raw.data || fields.size!=l->raw.size)return 0;
    r->walk_stage="nonfile table read";
    if(ha_read(r,table,methods,sizeof(methods)))return 0;
    r->walk_stage="nonfile method outside image";
    for(unsigned i=0;i<20;i++)if(!ha_image(r,methods[i],sizeof(empty)))return 0;
    /* Empty epilogue and raw-buffer getters are folded together. The six
     * default memory-advice/tracking methods also share a single return. */
    r->walk_stage="nonfile slots 12..17 mismatch";
    for(unsigned i=13;i<=17;i++)if(methods[i]!=methods[12])return 0;
    r->walk_stage="nonfile slots 2 and 19 differ";
    if(methods[2]!=methods[19])return 0;
    r->walk_stage="nonfile slots 12 and 19 alias";
    if(methods[19]==methods[12])return 0;
    r->walk_stage="nonfile slot 12 read";
    if(ha_read(r,methods[12],&ret,1))return 0;
    r->walk_stage="nonfile slot 12 ret mismatch";
    if(ret!=0xc3)return 0;
    r->walk_stage="nonfile slot 19 read";
    if(ha_read(r,methods[19],empty,sizeof(empty)))return 0;
    r->walk_stage="nonfile slot 19 empty return mismatch";
    return !memcmp(empty,"\x31\xc0\x31\xd2\xc3",sizeof(empty));
}

/* Only the reported 13.20 control bundle has evidence for this change.
 * A header match here merely selects a candidate for full comparison. */
static inline int hermes_control_variant(const struct source *s,const uint8_t *observed) {
    static const uint8_t hash[20]={
        0x41,0x8e,0x3c,0x52,0x22,0xbc,0xd8,0x08,0x56,0x94,
        0xb9,0x05,0x03,0x0d,0xc4,0x1d,0xa5,0x74,0xa4,0x68};
    return s->allocation && !strcmp(s->title,"NPXS40003") && s->length==6526324 &&
        ha_u32(s->data+8)==89 && ha_u32(s->data+32)==s->length &&
        !memcmp(s->data+12,hash,sizeof(hash)) &&
        ha_u32(s->data+100)==2649 && ha_u32(observed+100)==2450 &&
        !memcmp(s->data,observed,100) && !memcmp(s->data+104,observed+104,24);
}

/* On a patch span report the first byte where neither complete instruction
 * can still match. A valid applied prefix can differ from disk earlier. */
static inline int hermes_control_span(int pid,uintptr_t base,size_t at,const char *region,
                                      const uint8_t *expected,const uint8_t *applied,size_t n) {
    uint8_t bytes[4096];
    (void)region;
    if(n>sizeof(bytes) || anchor_copy(&pid,base+at,bytes,n)) {
        DIAG_EVENT("Hermes NPXS40003 read failed region=%s offset=0x%zx length=%zu",region,at,n);
        return 0;
    }
    if(!memcmp(bytes,expected,n) || (applied && !memcmp(bytes,applied,n)))return 1;
    size_t first=0,alternative=0;
    while(first<n && bytes[first]==expected[first])first++;
    if(applied)while(alternative<n && bytes[alternative]==applied[alternative])alternative++;
    size_t i=alternative>first?alternative:first;
    DIAG_EVENT("Hermes NPXS40003 mismatch region=%s offset=0x%zx expected=%02x observed=%02x reference=%s",
               region,at+i,alternative>first?applied[i]:expected[i],bytes[i],
               alternative>first?"applied":at?"disk":"registered");
    (void)i;
    return 0;
}

/* Compare the whole registered file while the graph is still stopped.
 * Only complete original or applied dimension instructions may differ.
 * Preserve the disk-derived originals for restore, even on a repeat apply. */
static inline int hermes_control_equal(int pid,const struct source *s,uintptr_t base,
                                      const uint8_t *observed) {
    if(!hermes_control_variant(s,observed) || s->plan.count!=2) {
        DIAG_EVENT("Hermes NPXS40003 unexpected header or patch count"); return 0;
    }
    if(!ha_pointer(base) || s->length>0x100000000000UL-base || !hbc_dump_range(pid,base,s->length)) {
        DIAG_EVENT("Hermes NPXS40003 mapped range rejected"); return 0;
    }
    if(!hermes_control_span(pid,base,0,"header",observed,NULL,128))return 0;
    size_t at=128;
    for(unsigned i=0;i<=s->plan.count;i++) {
        const struct hbc_patch *p=i<s->plan.count?&s->plan.patches[i]:NULL;
        size_t end=p?p->offset:s->length;
        if(end<at || end>s->length) {
            DIAG_EVENT("Hermes NPXS40003 invalid span end=0x%zx offset=0x%zx",end,at); return 0;
        }
        while(at<end) {
            size_t n=4096-((base+at)&4095);
            if(n>end-at)n=end-at;
            if(!hermes_control_span(pid,base,at,"body",s->data+at,NULL,n))return 0;
            at+=n;
        }
        if(!p)break;
        if(p->length!=5 || p->length>s->length-at || memcmp(s->data+at,p->before,p->length)) {
            DIAG_EVENT("Hermes NPXS40003 invalid disk patch offset=0x%zx",at); return 0;
        }
        if(!hermes_control_span(pid,base,at,"patch",p->before,p->after,p->length))return 0;
        at+=p->length;
    }
    return 1;
}
#endif
