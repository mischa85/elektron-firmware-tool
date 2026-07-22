/* aPLib-variant compressor: LZ77 + interlaced Elias-gamma, cost-optimal parse. */
#include "format.h"
#include <stdlib.h>
#include <stdio.h>

typedef struct { uint8_t *o; size_t cap, n; long tagpos; int tagbits, err; } packer;

static void put_bit(packer *p, int bit){
    if(p->tagbits==0){
        if(p->n>=p->cap){ p->err=1; return; }
        p->tagpos=(long)p->n; p->o[p->n++]=0; p->tagbits=8;
    }
    if(bit) p->o[p->tagpos] |= (1<<(p->tagbits-1));
    p->tagbits--;
}
static void put_byte(packer *p, uint8_t v){
    if(p->n>=p->cap){ p->err=1; return; }
    p->o[p->n++]=v;
}
static void put_gamma(packer *p, uint32_t v){
    int nb=0; for(uint32_t t=v; t; t>>=1) nb++;
    for(int i=nb-2;i>=0;i--){ put_bit(p,(v>>i)&1); put_bit(p, i==0); }
}
static void put_literal(packer *p, uint8_t b){ put_bit(p,1); put_byte(p,b); }

static int gamma_cost(uint32_t v){ int nb=0; for(;v;v>>=1)nb++; return 2*(nb-1); }
static int match_cost(uint32_t off, uint32_t L, uint32_t last_off){
    int b = 1 + (off==last_off ? 2 : gamma_cost((off+APLIB_OFFSET_BIAS)>>8)+8);
    uint32_t Lb = L-1-(off>APLIB_FAR_THRESHOLD?1:0);
    b += (Lb<=3) ? 2 : 2+gamma_cost(Lb-2);
    return b;
}
static void put_match(packer *p, uint32_t off, uint32_t matchlen, uint32_t *last_off){
    put_bit(p,0);
    if(off==*last_off){ put_gamma(p,APLIB_REUSE_GAMMA); }
    else { uint32_t raw=off+APLIB_OFFSET_BIAS; put_gamma(p,raw>>8); put_byte(p,raw&0xFF); *last_off=off; }
    uint32_t bonus = (off>APLIB_FAR_THRESHOLD) ? 1 : 0;
    uint32_t Lbase = matchlen - 1 - bonus;
    if(Lbase<=3){ put_bit(p,Lbase>>1); put_bit(p,Lbase&1); }
    else        { put_bit(p,0); put_bit(p,0); put_gamma(p,Lbase-2); }
}

#define HBITS 17
#define HSIZE (1<<HBITS)
#define MAX_CHAIN 2048
#define MAX_MATCH 2048
#define COST_INF 0xFFFFFFFFu

static inline uint32_t hash2(const uint8_t *d){
    return (((uint32_t)d[0]<<8) ^ d[1]) & (HSIZE-1);
}

/* common-prefix length of data[a..] and data[b..], capped. */
static inline uint32_t match_run(const uint8_t *data, size_t a, size_t b, uint32_t cap){
    uint32_t l=0; while(l<cap && data[a+l]==data[b+l]) l++; return l;
}

/* Cost-optimal forward DP with last-offset-reuse state and a 2-byte hash chain. */
size_t ap_pack(const uint8_t *data, size_t len, uint8_t *out, size_t outcap){
    if(outcap < APLIB_SECT_HDR) return (size_t)-1;
    packer p = { out, outcap, APLIB_SECT_HDR, -1, 0, 0 };

    if(len==0){ out[0]=out[1]=out[2]=out[3]=out[4]=out[5]=out[6]=out[7]=0; return APLIB_SECT_HDR; }

    int32_t  *head = malloc(HSIZE*sizeof(int32_t));
    int32_t  *prev = malloc(len*sizeof(int32_t));
    uint32_t *cost = malloc((len+1)*sizeof(uint32_t));
    uint32_t *lo   = malloc((len+1)*sizeof(uint32_t));
    int32_t  *from = malloc((len+1)*sizeof(int32_t));
    uint32_t *toff = malloc((len+1)*sizeof(uint32_t));
    uint32_t *tlen = malloc((len+1)*sizeof(uint32_t));   /* 0 => literal */
    if(!head||!prev||!cost||!lo||!from||!toff||!tlen){
        free(head);free(prev);free(cost);free(lo);free(from);free(toff);free(tlen);
        return (size_t)-1;
    }
    for(size_t k=0;k<HSIZE;k++) head[k]=-1;
    for(size_t k=0;k<=len;k++){ cost[k]=COST_INF; }
    cost[0]=0; lo[0]=1; from[0]=-1;

    #define RELAX(pos,nc,nl,frm,to,tl) do{ if((nc)<cost[pos]){ \
        cost[pos]=(nc); lo[pos]=(nl); from[pos]=(frm); toff[pos]=(to); tlen[pos]=(tl); } }while(0)

    for(size_t i=0;i<len;i++){
        if(cost[i]==COST_INF) continue;
        uint32_t bi=cost[i], loi=lo[i];
        uint32_t cap=(uint32_t)(len-i); if(cap>MAX_MATCH) cap=MAX_MATCH;
        RELAX(i+1, bi+APLIB_LIT_BITS, loi, (int32_t)i, 0u, 0u);
        if(i+1<len){
            if(i>=loi){                                  /* last-offset reuse */
                uint32_t rl=match_run(data,i-loi,i,cap);
                uint32_t mn=(loi>APLIB_FAR_THRESHOLD)?APLIB_MIN_MATCH+1:APLIB_MIN_MATCH;
                for(uint32_t cl=mn; cl<=rl; cl++)
                    RELAX(i+cl, bi+(uint32_t)match_cost(loi,cl,loi), loi, (int32_t)i, loi, cl);
            }
            int32_t j=head[hash2(data+i)]; int chain=MAX_CHAIN; uint32_t pm=1;
            while(j>=0 && chain--){
                uint32_t off=(uint32_t)(i-(size_t)j);
                uint32_t l=match_run(data,(size_t)j,i,cap);
                if(l>pm){
                    uint32_t mn=(off>APLIB_FAR_THRESHOLD)?APLIB_MIN_MATCH+1:APLIB_MIN_MATCH;
                    uint32_t start=(pm+1>mn)?pm+1:mn;
                    for(uint32_t cl=start; cl<=l; cl++)
                        RELAX(i+cl, bi+(uint32_t)match_cost(off,cl,loi), off, (int32_t)i, off, cl);
                    pm=l;
                    if(l>=cap) break;
                }
                j=prev[j];
            }
        }
        if((i)+1<len){ uint32_t h=hash2(data+i); prev[i]=head[h]; head[h]=(int32_t)i; }
    }

    size_t npos=0; for(int32_t j=(int32_t)len; j>0; j=from[j]) npos++;
    uint32_t *path=malloc((npos?npos:1)*sizeof(uint32_t));
    if(!path){ free(head);free(prev);free(cost);free(lo);free(from);free(toff);free(tlen); return (size_t)-1; }
    { size_t k=npos; for(int32_t j=(int32_t)len; j>0; j=from[j]) path[--k]=(uint32_t)j; }

    uint32_t last_off=1;
    for(size_t k=0;k<npos;k++){
        uint32_t pos=path[k]; int32_t src=from[pos];
        if(tlen[pos]==0) put_literal(&p, data[src]);
        else             put_match(&p, toff[pos], tlen[pos], &last_off);
        if(p.err) break;
    }
    /* End-of-stream: a match whose raw offset field decodes to APLIB_OFFSET_BIAS. */
    put_bit(&p, 0);
    put_gamma(&p, 0x1000002u);
    put_byte(&p, 0xFF);
    int err=p.err;
    free(head);free(prev);free(cost);free(lo);free(from);free(toff);free(tlen);free(path);
    if(err) return (size_t)-1;

    uint32_t stream = (uint32_t)(p.n - APLIB_SECT_HDR);
    out[0]=(stream>>24)&0xff; out[1]=(stream>>16)&0xff; out[2]=(stream>>8)&0xff; out[3]=stream&0xff;
    /* header = [stream length][32-bit sum of the stream bytes] */
    uint32_t ssum=0;
    for(size_t k=APLIB_SECT_HDR;k<p.n;k++) ssum+=out[k];
    out[4]=(ssum>>24)&0xff; out[5]=(ssum>>16)&0xff; out[6]=(ssum>>8)&0xff; out[7]=ssum&0xff;
    return p.n;
}

/* --------------------------- SysEx re-encode ------------------------------ */

/* Emit one F0 <body> F7 message; returns bytes written. */
static size_t emit_msg(uint8_t *out, const void *body, size_t bodylen){
    size_t o=0; out[o++]=SYX_START; memcpy(out+o,body,bodylen); o+=bodylen; out[o++]=SYX_END; return o;
}
/* Marker info: [0]=base seed, [1..3]=start block/seq, [4..6]=packet count (base-128). */
static void fill_marker(syx_marker *m, uint8_t dev, uint8_t kind, uint8_t base,
                        size_t npkt, const uint8_t tmpl[SYX_MARKER_INFO]){
    static const uint8_t dflt[SYX_MARKER_INFO]={0x10,0x00,0x01,0x72,0x01,0x06,0x6b};
    static const uint8_t mfr[3]=SYX_MFR_INIT; memcpy(m->mfr, mfr, 3);
    m->device=dev; m->reserved=0x00; m->command=SYX_CMD_MARKER; m->kind=kind;
    memcpy(m->info, tmpl ? tmpl : dflt, SYX_MARKER_INFO);
    m->info[0]=base;
    m->info[4]=(uint8_t)((npkt>>14)&SYX_MASK7);
    m->info[5]=(uint8_t)((npkt>>7)&SYX_MASK7);
    m->info[6]=(uint8_t)(npkt&SYX_MASK7);
}

static size_t encode_8in7(const uint8_t *in, size_t inlen, uint8_t *out){
    size_t o=0, i=0;
    while(i<inlen){
        size_t nd = (inlen-i<SYX_7IN8_GROUP) ? (inlen-i) : SYX_7IN8_GROUP;
        uint8_t ms=0;                                    /* MSBs of this group */
        for(size_t n=0;n<nd;n++) if(in[i+n]&SYX_HIGH_BIT) ms |= (1<<(SYX_7IN8_GROUP-1-n));
        out[o++]=ms;
        for(size_t n=0;n<nd;n++) out[o++]=in[i+n]&SYX_MASK7;
        i+=SYX_7IN8_GROUP;
    }
    return o;
}

static void print_packet(const char *tag, size_t k, const syx_data_packet *p){
    uint32_t block=((uint32_t)p->block[0]<<7)|p->block[1];
    printf("    %-8s pkt[%zu]  block=%-3u seq=%-3u  checksum=0x%02x\n",
           tag, k, block, p->seq, p->checksum);
}

/* ------------------- legacy transport (pre-ELE / ELEK) --------------------- */

/* 2+7+7 word packing: every 2 decoded bytes -> 3 payload bytes (2 high bits+7+7). */
static size_t encode_preele_payload(const uint8_t *in, size_t n, uint8_t *out){
    size_t o=0, k=0;
    for(; k+2<=n; k+=2){
        unsigned w=((unsigned)in[k]<<8)|in[k+1];
        out[o++]=(w>>14)&3; out[o++]=(w>>7)&SYX_MASK7; out[o++]=w&SYX_MASK7;
    }
    if(k<n){ unsigned w=((unsigned)in[k]<<8);
             out[o++]=(w>>14)&3; out[o++]=(w>>7)&SYX_MASK7; out[o++]=w&SYX_MASK7; }
    return o;
}
/* 24-bit value as 6 nibbles, one per byte, big-endian order. */
static void preele_nib6(uint32_t v, uint8_t nb[6]){
    nb[0]=(v>>20)&0xf; nb[1]=(v>>16)&0xf; nb[2]=(v>>12)&0xf;
    nb[3]=(v>>8)&0xf;  nb[4]=(v>>4)&0xf;  nb[5]=v&0xf;
}

typedef size_t (*legacy_codec)(const uint8_t *in, size_t n, uint8_t *out);

static size_t emit_legacy_data(uint8_t *out, uint8_t dev, const uint8_t nb[6],
                               const uint8_t *chunk, size_t n, legacy_codec pack){
    static const uint8_t MFR[3]=SYX_MFR_INIT;
    unsigned s=0; for(size_t k=0;k<n;k++) s+=chunk[k];
    uint8_t C=legacy_packet_checksum(dev, nb, s);
    size_t o=0;
    out[o++]=SYX_START; memcpy(out+o,MFR,3); o+=3;
    out[o++]=dev; out[o++]=0x00; out[o++]=SYX_CMD_DATA;
    out[o++]=(C>>4)&0xf; out[o++]=C&0xf;
    memcpy(out+o,nb,6); o+=6;
    o += pack(chunk, n, out+o);
    out[o++]=SYX_END;
    return o;
}

/* Encode a container into a legacy transport: N data packets, an empty data packet,
 * and an end marker carrying the total decoded length. Byte-identical to stock
 * MD/MM (2+7+7) and OT (8-in-7) .syx files. */
static uint8_t *legacy_encode(const uint8_t *container, size_t clen, uint8_t dev,
                              size_t dec_pkt, legacy_codec pack, size_t *out_len, int verbose){
    static const uint8_t MFR[3]=SYX_MFR_INIT;
    size_t npkt=(clen+dec_pkt-1)/dec_pkt;
    size_t cap=(npkt+2)*(dec_pkt*2 + LEGACY_THDR + 4) + 64;
    uint8_t *out=malloc(cap); size_t o=0, off=0;
    if(verbose){
        printf("=== sysex encode (device 0x%02x, %s) ===\n", dev, elektron_device_name(dev));
        printf("  decoded container     : %zu B  (%zu data packets, %zu B each)\n", clen, npkt, dec_pkt);
    }
    while(off<clen){
        size_t n=(clen-off<dec_pkt)?(clen-off):dec_pkt;
        uint8_t nb[6]; preele_nib6((uint32_t)(PREELE_COUNTER+off), nb);
        o += emit_legacy_data(out+o, dev, nb, container+off, n, pack);
        off += dec_pkt;
    }
    out[o++]=SYX_START; memcpy(out+o,MFR,3); o+=3;           /* empty data packet */
    out[o++]=dev; out[o++]=0x00; out[o++]=SYX_CMD_DATA; out[o++]=SYX_END;
    uint8_t tn[6]; preele_nib6((uint32_t)clen, tn);          /* end marker: total decoded length */
    out[o++]=SYX_START; memcpy(out+o,MFR,3); o+=3;
    out[o++]=dev; out[o++]=0x00; out[o++]=SYX_CMD_MARKER; memcpy(out+o,tn,6); o+=6;
    out[o++]=SYX_END;
    if(verbose) printf("  total messages        : %zu (%zu data + empty + end marker), %zu bytes\n", npkt+2, npkt, o);
    *out_len=o;
    return out;
}

uint8_t *preele_encode(const uint8_t *container, size_t clen, uint8_t dev, size_t *out_len, int verbose){
    return legacy_encode(container, clen, dev, PREELE_DEC_PKT, encode_preele_payload, out_len, verbose);
}
uint8_t *elek_encode(const uint8_t *container, size_t clen, uint8_t dev, size_t *out_len, int verbose){
    return legacy_encode(container, clen, dev, ELEK_DEC_PKT, encode_8in7, out_len, verbose);
}

uint8_t *syx_encode(const uint8_t *container, size_t clen, uint8_t dev,
                    const uint8_t preamble[SYX_PREAMBLE], uint8_t base,
                    const uint8_t marker_info[SYX_MARKER_INFO], size_t *out_len, int verbose){
    size_t total = SYX_PREAMBLE + clen;
    size_t npkt = total / SYX_DEC_PER_PKT + 1;        /* always a final (maybe empty) packet */
    size_t padded = npkt * SYX_DEC_PER_PKT;           /* last packet zero-padded to full */
    uint8_t *stream = calloc(1, padded ? padded : 1);
    memcpy(stream, preamble, SYX_PREAMBLE);
    memcpy(stream+SYX_PREAMBLE, container, clen);

    size_t cap = (npkt+2)*(SYX_PKT+2) + 256;          /* +2 per msg for F0/F7 */
    uint8_t *out = malloc(cap); size_t o=0;

    uint32_t start_block = marker_info ? (((uint32_t)marker_info[1]<<7)|marker_info[2]) : 1;
    uint32_t start_seq   = marker_info ? marker_info[3] : 0x72;

    if(verbose){
        printf("=== sysex encode (device 0x%02x, %s) ===\n", dev, elektron_device_name(dev));
        printf("  decoded stream        : %zu B (preamble %d + container %zu), padded to %zu\n",
               total, SYX_PREAMBLE, clen, padded);
        printf("  data packets          : %zu  (%d decoded B each, last zero-padded)\n",
               npkt, SYX_DEC_PER_PKT);
        printf("  packet body           : %d B = %d header + %d 8-in-7 payload + 1 checksum\n",
               SYX_PKT, SYX_HDR, SYX_ENC_PAY);
        printf("  start block/seq       : block=%u seq=%u  (counter wraps every %d packets)\n",
               start_block, start_seq, SYX_BLOCK_PKTS);
        printf("  packet-count field    : info[4..6] = %02x %02x %02x\n",
               (unsigned)((npkt>>14)&SYX_MASK7),(unsigned)((npkt>>7)&SYX_MASK7),(unsigned)(npkt&SYX_MASK7));
    }

    syx_marker mk;
    fill_marker(&mk, dev, MARKER_START, base, npkt, marker_info);
    if(verbose){ const uint8_t*b=(const uint8_t*)&mk;
        printf("  start marker          : "); for(size_t i=0;i<sizeof mk;i++) printf("%02x",b[i]); printf("\n"); }
    o += emit_msg(out+o, &mk, sizeof mk);

    /* block/seq is one 7-bit-wrapping counter starting at the marker's info[1..3]. */
    for(size_t k=0;k<npkt;k++){
        uint32_t cum = start_seq + (uint32_t)k;
        uint32_t block = start_block + (cum >> 7);
        syx_data_packet p = {
            .mfr=SYX_MFR_INIT, .device=dev, .reserved=0x00, .command=SYX_CMD_DATA,
            .block={(uint8_t)((block>>7)&SYX_MASK7), (uint8_t)(block&SYX_MASK7)},
            .seq=(uint8_t)(cum&SYX_MASK7),
        };
        encode_8in7(stream + k*SYX_DEC_PER_PKT, SYX_DEC_PER_PKT, p.payload);
        p.checksum = syx_block_checksum((const uint8_t*)&p, base);
        o += emit_msg(out+o, &p, sizeof p);
        if(verbose && (k<3 || k+3>=npkt)) print_packet("data", k, &p);
        else if(verbose && k==3) printf("    ...      (%zu packets)\n", npkt-6);
    }
    fill_marker(&mk, dev, MARKER_END, base, npkt, marker_info);
    if(verbose){ const uint8_t*b=(const uint8_t*)&mk;
        printf("  end marker            : "); for(size_t i=0;i<sizeof mk;i++) printf("%02x",b[i]); printf("\n"); }
    o += emit_msg(out+o, &mk, sizeof mk);

    if(verbose) printf("  total messages        : %zu (2 markers + %zu data), %zu bytes on the wire\n",
                       npkt+2, npkt, o);
    free(stream);
    *out_len=o;
    return out;
}
