/* elektron-firmware-tool -- inspect and modify Elektron instrument OS files (.syx). */
#include "format.h"
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/stat.h>

static int opt_verbose = 0;   /* -v: full report, packet dumps, key */

/* -------------------------------- helpers --------------------------------- */

static uint8_t *read_file(const char *path, size_t *len){
    FILE *f=fopen(path,"rb"); if(!f){ perror(path); return NULL; }
    fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
    uint8_t *b=malloc(n?n:1);
    if(fread(b,1,n,f)!=(size_t)n){ perror("read"); fclose(f); free(b); return NULL; }
    fclose(f); *len=(size_t)n; return b;
}

static int write_file(const char *path, const uint8_t *data, size_t n){
    FILE *f=fopen(path,"wb"); if(!f){ perror(path); return -1; }
    fwrite(data,1,n,f); fclose(f); return 0;
}

static int make_outdir(const char *path){
    char tmp[1024]; snprintf(tmp,sizeof tmp,"%s",path);
    size_t len=strlen(tmp);
    if(len && tmp[len-1]=='/') tmp[len-1]=0;
    for(char *p=tmp+1;*p;p++)
        if(*p=='/'){ *p=0; if(mkdir(tmp,0755)!=0 && errno!=EEXIST) return -1; *p='/'; }
    if(mkdir(tmp,0755)!=0 && errno!=EEXIST) return -1;
    return 0;
}

static int write_in_dir(const char *dir, const char *name, const uint8_t *d, size_t n){
    char fn[1024]; snprintf(fn,sizeof fn,"%s/%s", dir, name); return write_file(fn,d,n);
}

static void section_fname(char *dst, size_t cap, uint32_t id, const char *ext){
    snprintf(dst,cap,"section_%u_%s.%s", id, elektron_section_name(id), ext);
    for(char *p=dst;*p;p++) if(*p==' ')*p='_';
}

static int is_alnum(int ch){ return (ch>='0'&&ch<='9')||(ch>='A'&&ch<='Z')||(ch>='a'&&ch<='z'); }

/* Section display name: ELE3 ids are typed; pre-ELE is classified from content
 * (needs the decompressed bytes; NULL => "aPLib"). */
static const char *sec_name(container_type ct, uint32_t id, const uint8_t *dec, size_t dn){
    if(ct==CT_PREELE) return dec ? elektron_preele_section_name(dec, dn) : "aPLib";
    return elektron_section_name(id);
}

/* Extract the container's build/model and version. Their offsets vary per device
 * (and some prepend a non-alphanumeric byte), so locate the version by its
 * "<digit>.<digit>" pattern and take the model as the alnum run before it. */
static void header_fields(const uint8_t *c, int build_off, char *model, size_t mcap, char *ver, size_t vcap){
    int voff=-1;
    for(int i=build_off; i+2<ELE3_COUNT_OFF; i++)
        if(c[i]>='0'&&c[i]<='9' && c[i+1]=='.' && c[i+2]>='0'&&c[i+2]<='9'){ voff=i; break; }
    int i=build_off; while(i<ELE3_COUNT_OFF && !is_alnum(c[i])) i++;           /* skip leading junk */
    int end=(voff>=0)?voff:ELE3_COUNT_OFF; size_t n=0;
    for(; i<end && n+1<mcap && is_alnum(c[i]); i++) model[n++]=(char)c[i]; model[n]=0;
    n=0;
    if(voff>=0)
        for(i=voff; i<ELE3_COUNT_OFF && n+1<vcap && (is_alnum(c[i])||c[i]=='.'); i++) ver[n++]=(char)c[i];
    ver[n]=0;
}

static void report_header(const uint8_t *c, int build_off){
    char model[24], ver[24];
    header_fields(c, build_off, model, sizeof model, ver, sizeof ver);
    printf("  %-22s: %s\n", "build/model", model[0]?model:"?");
    printf("  %-22s: %s\n", "version", ver[0]?ver:"?");
}

/* Byte offset of the version/build header for a container type, or -1. */
static int header_off(container_type ct){
    return ct==CT_ELE2?ELE2_BUILD_OFF : ct==CT_ELEK?ELEK_BUILD_OFF : ct==CT_ELE3?ELE3_BUILD_OFF : -1;
}

static const char *container_type_name(container_type ct){
    return ct==CT_ELE2?"ELE2" : ct==CT_AD?"AD" : ct==CT_PREELE?"pre-ELE" : ct==CT_ELEK?"ELEK" : "ELE3";
}

static void print_hex(const char *label, const uint8_t *p, size_t n){
    printf("  %-22s: ", label);
    for(size_t i=0;i<n;i++) printf("%02x", p[i]);
    printf("\n");
}

/* Describe a captured transport marker by its command/kind byte. */
static const char *marker_kind(const uint8_t *m, int len){
    if(len<=PK_CMD) return "?";
    if(m[PK_CMD]==SYX_CMD_DATA)   return "empty packet";   /* pre-ELE/ELEK terminator */
    if(m[PK_CMD]==SYX_CMD_MARKER){
        if(len>PK_MARKER_KIND && m[PK_MARKER_KIND]==MARKER_START) return "start";
        return "end";                                      /* ELE3 kind 0x02, or legacy terminator */
    }
    return "?";
}

/* Find the HMAC key from a container's own sections: scan each decompressed
 * section for the key-material block, accept the key that reproduces the
 * container's trailer digest (last 32 bytes of 'csize'). */
static int container_find_key(const uint8_t *c, size_t clen, size_t csize, uint32_t cnt,
                              uint8_t *tmp, size_t tmpcap, uint8_t key[32], char *sbuf, size_t scap){
    if(csize<36 || csize>clen) return 0;
    const uint8_t *msg=c, *expect=c+csize-32; size_t msglen=csize-32;
    for(uint32_t s=0;s<cnt;s++){
        ele3_section sec=ele3_get_section(c,s);
        if(sec.offset+APLIB_SECT_HDR>clen) continue;
        size_t avail=clen-sec.offset, cl=(sec.comp_len&&sec.comp_len<=avail)?sec.comp_len:avail;
        size_t dn=ap_depack(c+sec.offset, cl, tmp, tmpcap, 1);
        if(dn==(size_t)-1 || dn==0) continue;
        if(elektron_extract_key(tmp, dn, msg, msglen, expect, key, sbuf, scap)) return 1;
    }
    return 0;
}

static int find_marker_info(const uint8_t *buf, size_t fsz, uint8_t *base,
                            uint8_t info[SYX_MARKER_INFO]){
    for(size_t i=0;i+1<fsz;i++){
        if(buf[i]!=SYX_START) continue;
        size_t j=i+1; while(j<fsz && buf[j]!=SYX_END) j++;
        if(j>=fsz) break;
        const uint8_t *m=buf+i+1; size_t mlen=j-(i+1);
        if(mlen>=PK_MARKER_BASE+SYX_MARKER_INFO && m[PK_CMD]==SYX_CMD_MARKER){
            *base=m[PK_MARKER_BASE];
            memcpy(info, m+PK_MARKER_BASE, SYX_MARKER_INFO);
            return 1;
        }
        i=j;
    }
    return 0;
}

/* ======================= firmware model (sysex + bin) ===================== */

/* The bin layer: the ELE3 container carried inside the .syx. */
typedef struct {
    const uint8_t *data; size_t len;              /* container bytes (into stream) */
    size_t declared_size;                         /* preamble size */
    container_type type;
    size_t trailer_bytes;                         /* container bytes past the 16-aligned section end */
    uint32_t nsections; ele3_section sections[ELE3_MAX_SECTIONS];
    int have_key; uint8_t key[32]; char key_str[ELEKTRON_KEY_STR_MAX+1];
} bin_info;

/* The sysex layer: the transport wrapping the container. The device id, base
 * seed, and marker are transport fields, so they live here, not in the bin. */
typedef struct {
    uint8_t device;
    transport_stats ts;
    uint32_t content_cksum;
    int have_marker; uint8_t base; uint8_t info[SYX_MARKER_INFO];
} sysex_info;

typedef struct {
    uint8_t *raw; size_t raw_len;                 /* .syx bytes (owned)        */
    uint8_t *stream; size_t stream_len;           /* decoded stream (owned)    */
    size_t container_off;                         /* preamble = stream[0, off) */
    int sysex_ok;                                 /* transport decoded         */
    sysex_info sysex;
    bin_info bin;
} firmware;

/* Load and fully parse a .syx: transport, container, sections, marker, key.
 * Returns 0 on success, -2 if not a supported OS .syx, -1 on error. */
static int fw_load(const char *path, firmware *fw){
    memset(fw, 0, sizeof *fw);
    fw->raw=read_file(path, &fw->raw_len);
    if(!fw->raw) return -1;
    if(!(fw->raw_len>0 && fw->raw[0]==SYX_START)) return -2;

    size_t dlen,moff; container_type ct;
    fw->stream=syx_transport_decode(fw->raw, fw->raw_len, &dlen, &moff, &ct,
                                    &fw->sysex.device, &fw->sysex.ts);
    if(!fw->stream) return -1;
    fw->sysex_ok=1;
    fw->stream_len=dlen; fw->container_off=moff; fw->bin.type=ct;
    fw->bin.data=fw->stream+moff; fw->bin.len=dlen-moff;

    if(ct==CT_PREELE){                        /* Machinedrum/Monomachine: [size][sum] sections */
        const uint8_t *pc=fw->bin.data; size_t pclen=fw->bin.len, poff=0; uint32_t pn=0;
        fw->bin.declared_size=pclen;
        while(poff+PREELE_SECT_HDR<=pclen && pn<ELE3_MAX_SECTIONS){
            uint32_t size=be32(pc+poff), sum=be32(pc+poff+4), calc=0;
            int ok = (size>=PREELE_MIN_SECT && (size_t)poff+PREELE_SECT_HDR+size<=pclen);
            if(ok){ for(uint32_t k=0;k<size;k++) calc+=pc[poff+PREELE_SECT_HDR+k]; ok=(calc==sum); }
            if(ok){
                fw->bin.sections[pn].id=pn; fw->bin.sections[pn].offset=(uint32_t)poff;
                fw->bin.sections[pn].comp_len=PREELE_SECT_HDR+size; fw->bin.sections[pn].dest=0;
                pn++; poff+=PREELE_SECT_HDR+size;
            } else poff++;                     /* inter-section metadata/padding: skip a byte */
        }
        fw->bin.nsections=pn; fw->bin.trailer_bytes=0; fw->bin.have_key=0;
        return 0;
    }
    if(ct==CT_ELEK){                          /* Octatrack: header + single [size][sum] section */
        uint32_t seclen=be32(fw->bin.data+ELEK_SECT_OFF);
        fw->bin.declared_size=fw->bin.len;
        fw->bin.nsections=1;
        fw->bin.sections[0].id=3;             /* present it as the MAIN OS section */
        fw->bin.sections[0].offset=ELEK_SECT_OFF;
        fw->bin.sections[0].comp_len=seclen+APLIB_SECT_HDR;
        fw->bin.sections[0].dest=0;
        fw->bin.trailer_bytes=0; fw->bin.have_key=0;
        return 0;
    }
    if((ct!=CT_ELE3 && ct!=CT_ELE2 && ct!=CT_AD) || moff<SYX_PREAMBLE) return -2;

    const uint8_t *c=fw->bin.data; size_t clen=fw->bin.len;
    fw->bin.declared_size=be32(fw->stream);
    fw->sysex.content_cksum=be32(fw->stream+4);
    fw->sysex.have_marker=find_marker_info(fw->raw, fw->raw_len, &fw->sysex.base, fw->sysex.info);

    if(ct==CT_ELE2){                          /* single OS section, no table, no digest */
        uint32_t seclen=be32(c+ELE2_SECT_OFF);
        fw->bin.nsections=1;
        fw->bin.sections[0].id=3;             /* present it as the MAIN OS section */
        fw->bin.sections[0].offset=ELE2_SECT_OFF;
        fw->bin.sections[0].comp_len=seclen+APLIB_SECT_HDR;
        fw->bin.sections[0].dest=be32(c+ELE2_DEST_OFF);
        fw->bin.trailer_bytes=0;
        return 0;
    }
    if(ct==CT_AD){                            /* 16-byte header + raw image */
        fw->bin.nsections=1;
        fw->bin.sections[0].id=3;
        fw->bin.sections[0].offset=AD_IMG_OFF;
        fw->bin.sections[0].comp_len=be32(c+AD_LEN_OFF);
        fw->bin.sections[0].dest=0;
        fw->bin.trailer_bytes=0;
        return 0;
    }

    fw->bin.nsections=be32(c+ELE3_COUNT_OFF);
    if(fw->bin.nsections>ELE3_MAX_SECTIONS) return -1;
    size_t sections_end=0;
    for(uint32_t s=0;s<fw->bin.nsections;s++){
        fw->bin.sections[s]=ele3_get_section(c,s);
        size_t e=fw->bin.sections[s].offset+fw->bin.sections[s].comp_len;
        if(e>sections_end) sections_end=e;
    }
    size_t aligned=(sections_end+15)&~(size_t)15;
    fw->bin.trailer_bytes=(fw->bin.declared_size>aligned)?fw->bin.declared_size-aligned:0;

    size_t tmpcap=64u<<20; uint8_t *tmp=malloc(tmpcap);
    fw->bin.have_key=container_find_key(c, clen, fw->bin.declared_size, fw->bin.nsections,
                                        tmp, tmpcap, fw->bin.key, fw->bin.key_str, sizeof fw->bin.key_str);
    free(tmp);
    return 0;
}

static void fw_free(firmware *fw){ free(fw->raw); free(fw->stream); fw->raw=fw->stream=NULL; }

static const ele3_section *fw_find_section(const firmware *fw, uint32_t id){
    for(uint32_t s=0;s<fw->bin.nsections;s++)
        if(fw->bin.sections[s].id==id) return &fw->bin.sections[s];
    return NULL;
}

/* ------------------------------- reporting -------------------------------- */

static void report_sysex(const firmware *fw){
    const transport_stats *ts=&fw->sysex.ts;
    printf("=== sysex transport ===\n");
    printf("  file size             : %zu bytes\n", ts->file_size);
    printf("  F0..F7 messages       : %zu\n", ts->nmsg);
    printf("  device                : 00 20 3C / 0x%02x (%s)\n",
           fw->sysex.device, elektron_device_name(fw->sysex.device));

    /* data packets and their integrity */
    printf("  data packets          : %zu  (%zu-byte, cmd 7E)\n", ts->ndata, ts->pkt_body);
    if(ts->pkt_body==SYX_PKT){
        printf("  blocks                : %d\n", ts->nblocks);
        printf("  packets/block         : min=%d max=%d\n", ts->min_pk, ts->max_pk);
        printf("  first block           : id=%ld  seq %ld..%ld\n", ts->first_block, ts->seq0, ts->seqN);
    }
    printf("  %-22s: %zu bytes (%zuB hdr + %zuB payload/pkt)\n",
           fw->bin.type==CT_PREELE ? "2+7+7 decoded" : "8-in-7 decoded",
           ts->decoded, ts->hdr, ts->pay);
    if(ts->pkt_ck_ok+ts->pkt_ck_bad>0)
        printf("  per-packet checksum   : %zu/%zu  [%s]\n",
               ts->pkt_ck_ok, ts->pkt_ck_ok+ts->pkt_ck_bad,
               ts->pkt_ck_bad ? "MISMATCH" : "ok");

    /* markers: raw bytes and the fields decoded from them */
    printf("  marker messages       : %zu\n", ts->nmarker);
    for(int k=0;k<ts->nmarker_saved;k++){
        char lbl[32]; snprintf(lbl, sizeof lbl, "marker[%d] (%dB)", k, ts->marker_len[k]);
        printf("    %-20s: ", lbl);
        for(int b=0;b<ts->marker_len[k];b++) printf("%02x", ts->marker[k][b]);
        printf("  (%s)\n", marker_kind(ts->marker[k], ts->marker_len[k]));
    }
    if(fw->sysex.have_marker){
        printf("  byte-125 base seed    : 0x%02x\n", fw->sysex.base);
        printf("  start block/seq       : block=%u seq=%u\n",
               (((uint32_t)fw->sysex.info[1]<<7)|fw->sysex.info[2]), fw->sysex.info[3]);
        uint32_t declared=((uint32_t)fw->sysex.info[4]<<14)|((uint32_t)fw->sysex.info[5]<<7)|fw->sysex.info[6];
        printf("  declared packet count : %u  [%s]\n", declared,
               declared==ts->ndata ? "ok" : "MISMATCH");
    }
}

static void report_bin(const firmware *fw){
    const bin_info *b=&fw->bin;
    const uint8_t *c=b->data; size_t clen=b->len, size=b->declared_size;
    printf("=== bin container (%s) ===\n", container_type_name(b->type));
    if(b->type==CT_AD){
        uint32_t stored=be32(c+AD_CRC_OFF), calc=crc32_calc(c+AD_IMG_OFF, b->sections[0].comp_len);
        printf("  format                : raw image (%u B)\n", b->sections[0].comp_len);
        printf("  image CRC-32          : stored 0x%08x  calc 0x%08x  [%s]\n",
               stored, calc, stored==calc?"ok":"MISMATCH");
    } else if(b->type==CT_PREELE){
        printf("  format                : aPLib sections (positional; no header table)\n");
    } else {
        report_header(c, header_off(b->type));
    }
    printf("  container size        : %zu bytes\n", size);
    if(b->type==CT_ELE3){                             /* content checksum: preamble field over the container */
        uint32_t calc=(size<=clen)?syx_content_checksum(c,size):0;
        printf("  content checksum      : stored 0x%08x  calc 0x%08x  [%s]\n",
               fw->sysex.content_cksum, calc, fw->sysex.content_cksum==calc?"ok":"MISMATCH");
    }
    printf("  sections              : %u\n", b->nsections);

    size_t tmpcap=64u<<20; uint8_t *tmp=malloc(tmpcap);
    printf("=== bin sections ===\n");
    for(uint32_t s=0;s<b->nsections;s++){
        ele3_section sec=b->sections[s];
        int oor = sec.offset+APLIB_SECT_HDR>clen;
        size_t dn=0;
        if(!oor){
            size_t avail=clen-sec.offset, cl=(sec.comp_len&&sec.comp_len<=avail)?sec.comp_len:avail;
            dn=ap_depack(c+sec.offset, cl, tmp, tmpcap, 1);
        }
        int ok = (dn!=(size_t)-1 && dn>0);
        printf("  id=%-2u %-10s  off=0x%06x  clen=0x%06x  dst=0x%08x",
               sec.id, sec_name(b->type, sec.id, ok?tmp:NULL, dn), sec.offset, sec.comp_len, sec.dest);
        if(oor){ printf("  (out of range)\n"); continue; }
        if(ok){
            uint32_t slen=be32(c+sec.offset), ss=be32(c+sec.offset+4), calc=0;
            for(uint32_t k=0;k<slen && sec.offset+APLIB_SECT_HDR+k<clen;k++) calc+=c[sec.offset+APLIB_SECT_HDR+k];
            printf("  -> %9zu B  stream-sum stored 0x%08x calc 0x%08x  [%s]\n",
                   dn, ss, calc, ss==calc?"ok":"MISMATCH");
        } else printf("  (raw/uncompressed)\n");
    }

    if(b->have_key){                                  /* only shown when a trailer exists */
        printf("=== bin trailer ===\n");
        printf("  type                  : HMAC-SHA256 digest\n");
        if(opt_verbose){                             /* key material: verbose only */
            printf("  derivation string     : \"%s\"\n", b->key_str);
            print_hex("key (from input)", b->key, 32);
        }
        if(size>=36 && size<=clen){
            uint8_t dig[32]; syx_content_digest(b->key, c, size-32, dig);
            int ok=!memcmp(dig, c+size-32, 32);
            if(opt_verbose){ print_hex("digest stored", c+size-32, 32); print_hex("digest calc", dig, 32); }
            printf("  digest                : [%s]\n", ok?"ok":"MISMATCH");
        }
    } else if(b->trailer_bytes!=0){
        printf("=== bin trailer ===\n");
        printf("  type                  : unrecognized (%zu bytes past sections)\n", b->trailer_bytes);
    }
    free(tmp);
}

static void fw_report(const firmware *fw){ report_sysex(fw); report_bin(fw); }

/* 1 if every integrity field present verifies (transport, container, sections,
 * trailer). Used for the concise summary; the full report shows each one. */
static int fw_all_ok(const firmware *fw){
    const bin_info *b=&fw->bin; const uint8_t *c=b->data; size_t clen=b->len, size=b->declared_size;
    if(fw->sysex.ts.pkt_ck_bad) return 0;
    if(fw->sysex.have_marker){
        uint32_t decl=((uint32_t)fw->sysex.info[4]<<14)|((uint32_t)fw->sysex.info[5]<<7)|fw->sysex.info[6];
        if(decl!=fw->sysex.ts.ndata) return 0;
    }
    if(b->type==CT_AD)
        return be32(c+AD_CRC_OFF)==crc32_calc(c+AD_IMG_OFF, b->sections[0].comp_len);
    if(b->type==CT_ELE3 && size<=clen && syx_content_checksum(c,size)!=fw->sysex.content_cksum) return 0;
    int ok=1; size_t tmpcap=64u<<20; uint8_t *tmp=malloc(tmpcap);
    for(uint32_t s=0;s<b->nsections && ok;s++){
        ele3_section sec=b->sections[s];
        if(sec.offset+APLIB_SECT_HDR>clen) continue;
        size_t avail=clen-sec.offset, cl=(sec.comp_len&&sec.comp_len<=avail)?sec.comp_len:avail;
        size_t dn=ap_depack(c+sec.offset, cl, tmp, tmpcap, 1);
        if(dn==(size_t)-1 || dn==0) continue;         /* raw section: no stream-sum */
        uint32_t slen=be32(c+sec.offset), ss=be32(c+sec.offset+4), calc=0;
        for(uint32_t k=0;k<slen && sec.offset+APLIB_SECT_HDR+k<clen;k++) calc+=c[sec.offset+APLIB_SECT_HDR+k];
        if(ss!=calc) ok=0;
    }
    free(tmp);
    if(ok && b->have_key && size>=36 && size<=clen){
        uint8_t dig[32]; syx_content_digest(b->key,c,size-32,dig);
        if(memcmp(dig,c+size-32,32)) ok=0;
    }
    return ok;
}

/* One-glance summary printed by default (the full report is behind -v). Lists
 * the sections with their ids so the user knows what to pass to -d / -c. */
static void fw_summary(const firmware *fw){
    const bin_info *b=&fw->bin; const uint8_t *c=b->data; size_t clen=b->len;
    printf("device    : %s (0x%02x)\n", elektron_device_name(fw->sysex.device), fw->sysex.device);
    int ho=header_off(b->type);
    if(ho>=0){
        char model[24], ver[24]; header_fields(c, ho, model, sizeof model, ver, sizeof ver);
        if(ver[0]) printf("version   : %s\n", ver);
    }
    printf("container : %s, %zu B\n", container_type_name(b->type), b->declared_size);
    printf("sections  :\n");
    size_t tmpcap=64u<<20; uint8_t *tmp=malloc(tmpcap);
    for(uint32_t s=0;s<b->nsections;s++){
        ele3_section sec=b->sections[s];
        size_t dn=0;
        if(sec.offset+APLIB_SECT_HDR<=clen){
            size_t avail=clen-sec.offset, cl=(sec.comp_len&&sec.comp_len<=avail)?sec.comp_len:avail;
            dn=ap_depack(c+sec.offset, cl, tmp, tmpcap, 1);
        }
        int ok=(dn!=(size_t)-1 && dn>0);
        const char *nm=sec_name(b->type, sec.id, ok?tmp:NULL, dn);
        if(ok) printf("  id %-2u  %-8s %9zu B\n", sec.id, nm, dn);
        else   printf("  id %-2u  %-8s %9u B (raw)\n", sec.id, nm, sec.comp_len);
    }
    free(tmp);
    printf("checksums : %s\n", fw_all_ok(fw)?"ok":"MISMATCH");
}

/* --------------------------- container assembly --------------------------- */

/* Append [pad][4-zero field][32-byte HMAC digest], the HMAC 16-byte aligned. */
static size_t append_trailer(uint8_t *c, size_t end, const uint8_t key[32]){
    size_t hmac_off=(end+4+15)&~(size_t)15;
    memset(c+end, 0, hmac_off-end);
    uint8_t dig[32];
    syx_content_digest(key, c, hmac_off, dig);
    memcpy(c+hmac_off, dig, 32);
    return hmac_off+32;
}

/* Fill the transport preamble: [0:4]=container size, [4:8]=content checksum. */
static void build_preamble(uint8_t preamble[SYX_PREAMBLE], const uint8_t *container, size_t clen){
    preamble[0]=clen>>24; preamble[1]=clen>>16; preamble[2]=clen>>8; preamble[3]=clen;
    uint32_t cck=syx_content_checksum(container, clen);
    preamble[4]=cck>>24; preamble[5]=cck>>16; preamble[6]=cck>>8; preamble[7]=cck;
}

/* A section replacement: raw decompressed bytes to put into section 'id'. */
typedef struct { uint32_t id; const char *file; uint8_t *data; size_t len; } override;

static const override *find_ov(const override *ovs, int n, uint32_t id){
    for(int i=0;i<n;i++) if(ovs[i].id==id) return &ovs[i];
    return NULL;
}

/* Rebuild the container into nc, keeping each section's stored bytes verbatim
 * unless it is overridden (recompressed if the section is compressed, stored
 * as-is if raw). Recomputes the section table. Returns the offset just past the
 * last section (the caller appends the trailer). */
static size_t rebuild_container(const bin_info *b, uint8_t *nc,
                                const override *ovs, int novs,
                                uint8_t *tmp, size_t tmpcap){
    const uint8_t *c=b->data; size_t clen=b->len; uint32_t cnt=b->nsections;
    uint32_t order[ELE3_MAX_SECTIONS]; size_t first_off=clen;
    for(uint32_t s=0;s<cnt;s++){ order[s]=s; if(b->sections[s].offset<first_off) first_off=b->sections[s].offset; }
    for(uint32_t a=0;a<cnt;a++) for(uint32_t bb=a+1;bb<cnt;bb++)
        if(b->sections[order[bb]].offset<b->sections[order[a]].offset){ uint32_t t=order[a];order[a]=order[bb];order[bb]=t; }

    memcpy(nc, c, first_off);
    size_t pos=first_off;
    for(uint32_t k=0;k<cnt;k++){
        uint32_t s=order[k]; ele3_section sec=b->sections[s];
        const override *ov=find_ov(ovs, novs, sec.id);
        pos=(pos+15)&~(size_t)15;
        size_t avail=clen-sec.offset, cl=(sec.comp_len&&sec.comp_len<=avail)?sec.comp_len:avail;
        size_t dn=ap_depack(c+sec.offset, cl, tmp, tmpcap, 1);
        int compressed=(dn!=(size_t)-1 && dn>0);
        const uint8_t *sdata; size_t slen; uint8_t *packed=NULL;
        if(ov && compressed){
            size_t pcap=ov->len+ov->len/2+256; packed=malloc(pcap);
            slen=ap_pack(ov->data, ov->len, packed, pcap); sdata=packed;
        } else if(ov){
            sdata=ov->data; slen=ov->len;
        } else {
            sdata=c+sec.offset; slen=sec.comp_len;
        }
        memcpy(nc+pos, sdata, slen);
        uint8_t *e=nc+ELE3_TABLE_OFF+s*ELE3_ENTRY_SZ;
        e[4]=pos>>24; e[5]=pos>>16; e[6]=pos>>8; e[7]=pos;
        e[8]=slen>>24; e[9]=slen>>16; e[10]=slen>>8; e[11]=slen;
        free(packed);
        pos+=slen;
    }
    return pos;
}

/* ELE2: single OS section at 0x18, no section table, container padded to even. */
static size_t build_ele2(const bin_info *b, uint8_t *nc,
                         const override *ovs, int novs){
    const uint8_t *c=b->data;
    memcpy(nc, c, ELE2_SECT_OFF);                    /* header up to the section */
    const override *ov=find_ov(ovs, novs, 3);
    const uint8_t *sdata; size_t slen; uint8_t *packed=NULL;
    if(ov){
        size_t pcap=ov->len+ov->len/2+256; packed=malloc(pcap);
        slen=ap_pack(ov->data, ov->len, packed, pcap); sdata=packed;
    } else {
        sdata=c+ELE2_SECT_OFF; slen=b->sections[0].comp_len;   /* keep original stream */
    }
    memcpy(nc+ELE2_SECT_OFF, sdata, slen);
    free(packed);
    size_t pos=ELE2_SECT_OFF+slen;
    return pos + (pos & 1);                           /* pad to even */
}

/* AD (Analog Drive): 16-byte header + raw image; recompute image length @0x04
 * and the image CRC-32 @0x08. */
static size_t build_ad(const bin_info *b, uint8_t *nc, const override *ovs, int novs){
    const uint8_t *c=b->data;
    memcpy(nc, c, AD_IMG_OFF);                        /* keep the 16-byte header */
    const override *ov=find_ov(ovs, novs, 3);
    const uint8_t *img=ov?ov->data:c+AD_IMG_OFF;
    size_t imglen=ov?ov->len:b->sections[0].comp_len;
    memcpy(nc+AD_IMG_OFF, img, imglen);
    nc[AD_LEN_OFF]=imglen>>24; nc[AD_LEN_OFF+1]=imglen>>16; nc[AD_LEN_OFF+2]=imglen>>8; nc[AD_LEN_OFF+3]=imglen;
    uint32_t crc=crc32_calc(nc+AD_IMG_OFF, imglen);
    nc[AD_CRC_OFF]=crc>>24; nc[AD_CRC_OFF+1]=crc>>16; nc[AD_CRC_OFF+2]=crc>>8; nc[AD_CRC_OFF+3]=crc;
    return AD_IMG_OFF+imglen;
}

/* ELEK (Octatrack): header + single [size][sum] aPLib section at 0x12, plus any
 * trailing padding. Recompress the section on override; preserve the tail verbatim. */
static size_t build_elek(const bin_info *b, uint8_t *nc, const override *ovs, int novs){
    const uint8_t *c=b->data; size_t clen=b->len;
    memcpy(nc, c, ELEK_SECT_OFF);                     /* ELEK header (magic/build/version) */
    const override *ov=find_ov(ovs, novs, 3);
    size_t sec_end=ELEK_SECT_OFF+b->sections[0].comp_len;
    const uint8_t *sdata; size_t slen; uint8_t *packed=NULL;
    if(ov){
        size_t pcap=ov->len+ov->len/2+256; packed=malloc(pcap);
        slen=ap_pack(ov->data, ov->len, packed, pcap); sdata=packed;
    } else { sdata=c+ELEK_SECT_OFF; slen=b->sections[0].comp_len; }
    memcpy(nc+ELEK_SECT_OFF, sdata, slen);
    size_t pos=ELEK_SECT_OFF+slen;
    if(clen>sec_end){ memcpy(nc+pos, c+sec_end, clen-sec_end); pos+=clen-sec_end; }  /* trailing padding */
    free(packed);
    return pos;
}

/* pre-ELE (Machinedrum/Monomachine): rebuild by walking sections in offset order,
 * preserving inter-section metadata (gaps) verbatim and recompressing overrides.
 * ap_pack already emits the [size][sum] section header. Returns new container len. */
static size_t build_preele(const bin_info *b, uint8_t *nc, const override *ovs, int novs){
    const uint8_t *c=b->data; size_t clen=b->len, pos=0, prev_end=0;
    for(uint32_t s=0;s<b->nsections;s++){
        ele3_section sec=b->sections[s];
        if(sec.offset>prev_end){ memcpy(nc+pos, c+prev_end, sec.offset-prev_end); pos+=sec.offset-prev_end; }
        const override *ov=find_ov(ovs, novs, sec.id);
        if(ov){
            size_t pcap=ov->len+ov->len/2+256; uint8_t *packed=malloc(pcap);
            size_t slen=ap_pack(ov->data, ov->len, packed, pcap);
            memcpy(nc+pos, packed, slen); pos+=slen; free(packed);
        } else {
            memcpy(nc+pos, c+sec.offset, sec.comp_len); pos+=sec.comp_len;
        }
        prev_end=sec.offset+sec.comp_len;
    }
    if(clen>prev_end){ memcpy(nc+pos, c+prev_end, clen-prev_end); pos+=clen-prev_end; }
    return pos;
}

/* Overwrite the container's version string in-place (space-padded to the field's
 * writable width). The field is located exactly as report_header reads it. Returns
 * 0 ok, -1 no version field, -2 unsupported container, -3 new string too long. */
static int set_version(uint8_t *c, container_type ct, const char *ver){
    int voff=-1, fend;
    if(ct==CT_ELE3 || ct==CT_ELE2){
        int start = ct==CT_ELE2?ELE2_BUILD_OFF:ELE3_BUILD_OFF;
        for(int i=start; i+2<ELE3_COUNT_OFF; i++)
            if(c[i]>='0'&&c[i]<='9' && c[i+1]=='.' && c[i+2]>='0'&&c[i+2]<='9'){ voff=i; break; }
        if(voff<0) return -1;
        for(fend=voff; fend<ELE3_COUNT_OFF && (is_alnum(c[fend])||c[fend]=='.'||c[fend]==' '); fend++);
    } else if(ct==CT_ELEK){
        voff=ELEK_VERSION_OFF;
        for(fend=voff; fend<ELEK_SECT_OFF && (is_alnum(c[fend])||c[fend]=='.'||c[fend]==' '); fend++);
    } else return -2;                                   /* pre-ELE version is in section-gap metadata */
    int cap=fend-voff, nl=(int)strlen(ver);
    if(nl>cap) return -3;
    for(int i=0;i<cap;i++) c[voff+i] = (i<nl) ? (uint8_t)ver[i] : ' ';
    return 0;
}

/* -------------------------------- commands -------------------------------- */

/* Decompress sections out of a .syx into outdir. */
static int cmd_extract(const char *in, const char *outdir, const uint32_t *ids, int nids, int want_all){
    firmware fw; int rc=fw_load(in, &fw);
    if(rc!=0){ fprintf(stderr,"extract: %s is not a supported Elektron OS .syx\n", in); fw_free(&fw); return 1; }
    if(make_outdir(outdir)!=0){ fprintf(stderr,"cannot create %s: %s\n", outdir, strerror(errno)); fw_free(&fw); return 1; }

    if(opt_verbose) fw_report(&fw);
    printf("=== extract -> %s ===\n", outdir);
    const uint8_t *c=fw.bin.data; size_t clen=fw.bin.len;
    size_t outcap=64u<<20; uint8_t *ob=malloc(outcap);
    for(uint32_t s=0;s<fw.bin.nsections;s++){
        ele3_section sec=fw.bin.sections[s];
        int want=want_all;
        for(int q=0;q<nids && !want;q++) if(ids[q]==sec.id) want=1;
        if(!want) continue;
        if(sec.offset+APLIB_SECT_HDR>clen){ fprintf(stderr,"  section %u out of range\n", sec.id); continue; }
        size_t avail=clen-sec.offset, cl=(sec.comp_len&&sec.comp_len<=avail)?sec.comp_len:avail;
        size_t n=ap_depack(c+sec.offset, cl, ob, outcap, 1);
        char name[128];
        if(n!=(size_t)-1 && n>0){
            if(fw.bin.type==CT_PREELE){
                char k[16]; snprintf(k,sizeof k,"%s",elektron_preele_section_name(ob,n));
                for(char *p=k;*p;p++) if(*p==' ')*p='_';
                snprintf(name,sizeof name,"section_%u_%s.bin",sec.id,k);
            } else section_fname(name,sizeof name,sec.id,"bin");
            write_in_dir(outdir,name,ob,n);
            printf("  %-28s %zu B\n", name, n);
        } else {
            size_t rn=(sec.offset+sec.comp_len<=clen)?sec.comp_len:clen-sec.offset;
            if(fw.bin.type==CT_PREELE) snprintf(name,sizeof name,"section_%u.raw",sec.id);
            else section_fname(name,sizeof name,sec.id,"raw");
            write_in_dir(outdir,name,c+sec.offset,rn);
            printf("  %-28s %zu B (raw)\n", name, rn);
        }
    }
    for(int q=0;q<nids;q++) if(!fw_find_section(&fw, ids[q])) fprintf(stderr,"  (no section id=%u)\n", ids[q]);
    free(ob); fw_free(&fw); return 0;
}

/* Replace one or more sections with raw files, recompute every gate, write a new
 * .syx. Everything (device, base, marker, other sections) comes from in_syx. */
static int cmd_build(const char *in_syx, const char *out_syx, override *ovs, int novs, const char *newver){
    firmware fw; int rc=fw_load(in_syx, &fw);
    if(rc!=0){ fprintf(stderr,"replace: %s is not a supported Elektron OS .syx\n", in_syx); fw_free(&fw); return 1; }
    if(!fw.bin.have_key && fw.bin.trailer_bytes!=0){
        fprintf(stderr,"replace: %s has an unrecognized %zu-byte container trailer; cannot rebuild safely\n",
                elektron_device_name(fw.sysex.device), fw.bin.trailer_bytes);
        fw_free(&fw); return 1;
    }
    for(int i=0;i<novs;i++){
        if(!fw_find_section(&fw, ovs[i].id)){ fprintf(stderr,"replace: no section id=%u\n", ovs[i].id); fw_free(&fw); return 1; }
        ovs[i].data=read_file(ovs[i].file, &ovs[i].len);
        if(!ovs[i].data){ fw_free(&fw); return 1; }
    }

    if(opt_verbose) fw_report(&fw);
    printf("=== replace -> %s ===\n", out_syx);
    size_t cap=fw.bin.len*2 + (32u<<20); uint8_t *nc=calloc(1,cap);
    size_t tmpcap=64u<<20; uint8_t *tmp=malloc(tmpcap);
    for(int i=0;i<novs;i++){
        const ele3_section *sec=fw_find_section(&fw, ovs[i].id);
        size_t avail=fw.bin.len-sec->offset, cl=(sec->comp_len&&sec->comp_len<=avail)?sec->comp_len:avail;
        size_t dn=ap_depack(fw.bin.data+sec->offset, cl, tmp, tmpcap, 1);
        printf("  id=%u (%s) <- %s (%zu B, %s)\n", ovs[i].id, elektron_section_name(ovs[i].id),
               ovs[i].file, ovs[i].len, (dn!=(size_t)-1 && dn>0) ? "compressed" : "stored raw");
    }
    size_t nclen=0, ele3_pos=0; int is_ele3=(fw.bin.type==CT_ELE3);
    if(fw.bin.type==CT_ELE2){
        nclen=build_ele2(&fw.bin, nc, ovs, novs);
        printf("  trailer               : none (ELE2, even-padded)\n");
    } else if(fw.bin.type==CT_AD){
        nclen=build_ad(&fw.bin, nc, ovs, novs);
        printf("  trailer               : none (AD raw image, CRC-32 recomputed)\n");
    } else if(fw.bin.type==CT_PREELE){
        nclen=build_preele(&fw.bin, nc, ovs, novs);
        printf("  trailer               : none (pre-ELE, sections + metadata)\n");
    } else if(fw.bin.type==CT_ELEK){
        nclen=build_elek(&fw.bin, nc, ovs, novs);
        printf("  trailer               : none (ELEK, header + section)\n");
    } else {
        ele3_pos=rebuild_container(&fw.bin, nc, ovs, novs, tmp, tmpcap);
        nclen=ele3_pos;                              /* ELE3 trailer appended after version */
    }

    if(newver){                                      /* set version before any checksum/HMAC covers it */
        int vr=set_version(nc, fw.bin.type, newver);
        if(vr==0)       printf("  version               : set to \"%s\"\n", newver);
        else if(vr==-2) printf("  version               : (not editable for %s; unchanged)\n",
                               fw.bin.type==CT_PREELE?"pre-ELE":"this container");
        else if(vr==-3) printf("  version               : (\"%s\" too long for field; unchanged)\n", newver);
        else            printf("  version               : (field not found; unchanged)\n");
    }

    if(is_ele3){
        nclen = fw.bin.have_key ? append_trailer(nc, ele3_pos, fw.bin.key) : (ele3_pos+15)&~(size_t)15;
        printf("  trailer               : %s\n", fw.bin.have_key?"HMAC-SHA256":"none");
    }
    printf("  container             : %zu -> %zu bytes\n", fw.bin.declared_size, nclen);

    size_t olen; uint8_t *osyx;
    if(fw.bin.type==CT_PREELE){
        osyx=preele_encode(nc, nclen, fw.sysex.device, &olen, opt_verbose);
    } else if(fw.bin.type==CT_ELEK){
        osyx=elek_encode(nc, nclen, fw.sysex.device, &olen, opt_verbose);
    } else {
        uint8_t preamble[SYX_PREAMBLE]; build_preamble(preamble, nc, nclen);
        if(opt_verbose) printf("  content checksum      : 0x%08x\n", be32(preamble+4));
        osyx=syx_encode(nc, nclen, fw.sysex.device, preamble, fw.sysex.base,
                        fw.sysex.have_marker?fw.sysex.info:NULL, &olen, opt_verbose);
    }
    int r=write_file(out_syx, osyx, olen);
    if(!r) printf("=== wrote %s (%zu bytes, %s) ===\n", out_syx, olen, elektron_device_name(fw.sysex.device));
    for(int i=0;i<novs;i++) free(ovs[i].data);
    free(nc); free(tmp); free(osyx); fw_free(&fw); return r?1:0;
}

static int cmd_info(const char *in){
    firmware fw; int rc=fw_load(in, &fw);
    if(rc==0){ if(opt_verbose) fw_report(&fw); else fw_summary(&fw); fw_free(&fw); return 0; }
    if(rc==-2 && fw.sysex_ok){
        report_sysex(&fw);
        printf("=== bin container ===\n");
        printf("  type                  : unrecognized (no known container magic)\n");
        fw_free(&fw); return 0;
    }
    fprintf(stderr,"info: %s is not a recognizable Elektron OS .syx\n", in);
    fw_free(&fw); return 1;
}

/* ---------------------------------- main ---------------------------------- */

static void print_usage(const char *prog, FILE *o){
    fprintf(o,
"usage:\n"
"  %s -i <in.syx>                                    report every layer (verifies all checksums)\n"
"  %s -i <in.syx> [-d N]... -o <outdir>              decompress sections (all if no -d)\n"
"  %s -i <in.syx>  -c N <file>... [-V VER] -o <out.syx>   replace sections / set version\n"
"  %s -h\n"
"\n"
"  -i, --input   <file>   input .syx (also accepted as a bare argument)\n"
"  -o, --output  <path>   output folder (with -d) or .syx (with -c/-V)\n"
"  -d, --decompress N     decompress section N (repeatable)\n"
"  -c, --compress   N F   replace section N with raw file F (repeatable)\n"
"  -V, --version   VER    set the version string in the output .syx (ELE3/ELE2/ELEK)\n"
"  -v, --verbose          verbose output\n",
        prog, prog, prog, prog);
}

/* Parse the numeric id argument following -d / -c. */
static int parse_id(const char *s, uint32_t *out){
    char *end; unsigned long v=strtoul(s,&end,0);
    if(*end || end==s) return -1;
    *out=(uint32_t)v; return 0;
}

int main(int argc, char **argv){
    const char *input=NULL, *output=NULL, *newver=NULL;
    uint32_t d_ids[ELE3_MAX_SECTIONS]; int nd=0;
    override ovs[ELE3_MAX_SECTIONS]; int nc=0;

    for(int i=1;i<argc;i++){
        const char *a=argv[i];
        if(!strcmp(a,"-h")||!strcmp(a,"--help")){ print_usage(argv[0], stdout); return 0; }
        else if(!strcmp(a,"-i")||!strcmp(a,"--input")){
            if(i+1>=argc){ fprintf(stderr,"-i needs a .syx\n"); return 2; } input=argv[++i];
        }
        else if(!strcmp(a,"-o")||!strcmp(a,"--output")){
            if(i+1>=argc){ fprintf(stderr,"-o needs a path\n"); return 2; } output=argv[++i];
        }
        else if(!strcmp(a,"-v")||!strcmp(a,"--verbose")){ opt_verbose=1; }
        else if(!strcmp(a,"-V")||!strcmp(a,"--version")){
            if(i+1>=argc){ fprintf(stderr,"-V needs a version string\n"); return 2; } newver=argv[++i];
        }
        else if(!strcmp(a,"-d")||!strcmp(a,"--decompress")){
            if(i+1>=argc || parse_id(argv[++i], &d_ids[nd])){ fprintf(stderr,"-d needs a section id (number)\n"); return 2; }
            if(nd<ELE3_MAX_SECTIONS) nd++;
        }
        else if(!strcmp(a,"-c")||!strcmp(a,"--compress")){
            if(i+2>=argc || parse_id(argv[i+1], &ovs[nc].id)){ fprintf(stderr,"-c needs <id> <file>\n"); return 2; }
            ovs[nc].file=argv[i+2]; ovs[nc].data=NULL; ovs[nc].len=0; i+=2;
            if(nc<ELE3_MAX_SECTIONS) nc++;
        }
        else if(a[0]=='-' && a[1]){ fprintf(stderr,"unknown option: %s\n", a); return 2; }
        else if(!input) input=a;
        else { fprintf(stderr,"unexpected argument: %s\n", a); return 2; }
    }

    if(!input){ print_usage(argv[0], stderr); return 2; }
    if(nc>0 || newver){
        if(!output){ fprintf(stderr,"%s needs -o <out.syx>\n", nc>0?"compress":"version"); return 2; }
        return cmd_build(input, output, ovs, nc, newver);
    }
    if(nd>0 || output){
        if(!output){ fprintf(stderr,"extract needs -o <outdir>\n"); return 2; }
        return cmd_extract(input, output, d_ids, nd, nd==0);
    }
    return cmd_info(input);
}
