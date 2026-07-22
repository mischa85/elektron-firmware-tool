/* aPLib-variant depacker and SysEx transport decode. */
#include "format.h"
#include <stdio.h>
#include <stdlib.h>

typedef struct { const uint8_t *ip, *iend; uint32_t tag; int err; } bitstate;

static int gb_read(bitstate *b){ if(b->ip>=b->iend){b->err=1;return 0;} return *b->ip++; }

static int getbit(bitstate *b){
    b->tag <<= 1;
    if((b->tag & 0xFF)==0){ uint32_t by=(uint32_t)gb_read(b); b->tag=(by<<1)|1; return (by>>7)&1; }
    return (b->tag>>8)&1;
}
static uint32_t getgamma(bitstate *b){
    uint32_t v=1;
    for(;;){ v=(v<<1)+getbit(b); if(getbit(b)) break; if(b->err||v>0x02000000u) break; }
    return v;
}

size_t ap_depack(const uint8_t *src, size_t srclen, uint8_t *out, size_t outcap, int allow_trunc){
    bitstate b; b.ip=src+APLIB_SECT_HDR; b.iend=src+srclen; b.tag=0; b.err=0;
    if(b.ip>b.iend) return (size_t)-1;
    uint8_t *op=out, *oend=out+outcap; uint32_t last_off=1;
    #define AP_END() do{ if(allow_trunc) goto done; return (size_t)-1; }while(0)
    for(;;){
        if(b.err) AP_END();
        if(getbit(&b)){ if(op>=oend) return (size_t)-1; if(b.ip>=b.iend) AP_END(); *op++=*b.ip++; continue; }
        uint32_t g=getgamma(&b), off;
        if(g==APLIB_REUSE_GAMMA){ off=last_off; }
        else { off=(g<<8)+(uint32_t)gb_read(&b); if(b.err) AP_END();
               if(off==APLIB_OFFSET_BIAS) break; off-=APLIB_OFFSET_BIAS; last_off=off; }
        uint32_t L; int ba=getbit(&b), bb=getbit(&b); uint32_t sl=(uint32_t)(2*ba+bb);
        if(sl) L=sl; else L=getgamma(&b)+2;
        if(b.err) AP_END();
        if(off>APLIB_FAR_THRESHOLD) L+=1;
        uint32_t n=L+1;
        if(off==0 || (size_t)(op-out)<off) return (size_t)-1;
        if(op+n>oend) return (size_t)-1;
        const uint8_t *cp=op-off; while(n--) *op++=*cp++;
    }
done:
    #undef AP_END
    /* empty output only counts for a truncation-tolerant caller; else "not aPLib". */
    return (op==out && !allow_trunc) ? (size_t)-1 : (size_t)(op-out);
}

uint8_t elektron_peek_device(const uint8_t *buf, size_t fsz){
    for(size_t i=0;i<fsz;i++){
        if(buf[i]!=SYX_START) continue;
        size_t j=i+1; while(j<fsz && buf[j]!=SYX_END) j++;
        if(j>=fsz) break;
        if(j-(i+1) > PK_DEV) return buf[i+1+PK_DEV];
        i=j;
    }
    return 0;
}

/* 2+7+7 word packing: every 3 payload bytes -> one 16-bit word -> 2 decoded bytes. */
static void decode_preele(uint8_t *dec, size_t *dpos, const uint8_t *p, size_t plen){
    for(size_t k=0; k+3<=plen; k+=3){
        unsigned w=((p[k]&3)<<14)|((unsigned)(p[k+1]&SYX_MASK7)<<7)|(p[k+2]&SYX_MASK7);
        dec[(*dpos)++]=(uint8_t)(w>>8); dec[(*dpos)++]=(uint8_t)w;
    }
}

/* 8-in-7, MSB-first: each group is one MSB byte + up to 7 data bytes. */
static void decode_payload(uint8_t *dec, size_t *dpos, const uint8_t *p, size_t plen){
    for(size_t k=0;k<plen;k+=SYX_7IN8_GROUP+1){
        uint8_t ms=p[k];
        size_t nd = (plen-k-1)<SYX_7IN8_GROUP ? (plen-k-1) : SYX_7IN8_GROUP;
        for(size_t n=0;n<nd;n++)
            dec[(*dpos)++] = (uint8_t)(p[k+1+n] |
                (((ms>>(SYX_7IN8_GROUP-1-n))&1) ? SYX_HIGH_BIT : 0));
    }
}

uint8_t *syx_transport_decode(const uint8_t *buf, size_t fsz, size_t *dec_len,
                              size_t *magic_off, container_type *ct, uint8_t *dev_out,
                              transport_stats *ts){
    size_t pkt=0; uint8_t dev=0;
    { size_t i=0, cnt[512]={0};
      while(i<fsz){
        if(buf[i]!=SYX_START){ i++; continue; }
        size_t j=i+1; while(j<fsz && buf[j]!=SYX_END) j++;
        if(j>=fsz) break;
        const uint8_t *m=buf+i+1; size_t mlen=j-(i+1);
        if(mlen>PK_DEV && !dev) dev=m[PK_DEV];
        if(m[PK_CMD]==SYX_CMD_DATA && mlen<512) cnt[mlen]++;
        i=j+1;
      }
      size_t best=0; for(size_t L=16;L<512;L++) if(cnt[L]>best){ best=cnt[L]; pkt=L; } }
    if(!pkt) return NULL;
    int preele = (dev==DEV_MACHINEDRUM || dev==DEV_MONOMACHINE);
    size_t hdr = (pkt==SYX_PKT)?SYX_HDR:LEGACY_THDR;
    size_t pay = (pkt==SYX_PKT)?SYX_ENC_PAY:(pkt-hdr);

    uint8_t *dec = malloc(fsz); size_t dpos=0;
    size_t nmsg=0, ndata=0, nmarker=0;
    size_t pk_ok=0, pk_bad=0; uint8_t ckbase=0; int have_ckbase=0;   /* per-packet checksum */
    int nblocks=0, min_pk=1<<30, max_pk=0, cur_pk=0;
    long cur_block=-1, first_block=-1, seq0=-1, seqN=-1;
    uint8_t mk[2][16]; int mkl[2]={0,0}, nmk=0;

    size_t i=0;
    while(i<fsz){
        if(buf[i]!=SYX_START){ i++; continue; }
        size_t j=i+1; while(j<fsz && buf[j]!=SYX_END) j++;
        if(j>=fsz) break;
        const uint8_t *m=buf+i+1; size_t mlen=j-(i+1);
        nmsg++;
        /* legacy transports end with a SHORT data packet: match by command, not size. */
        int legacy = (pkt != (size_t)SYX_PKT);
        int is_data = legacy ? (m[PK_CMD]==SYX_CMD_DATA && mlen>hdr)
                             : (mlen==pkt && m[PK_CMD]==SYX_CMD_DATA);
        if(is_data){
            ndata++;
            size_t before=dpos;
            if(preele){
                decode_preele(dec,&dpos,m+hdr,mlen-hdr);
            } else if(pkt==SYX_PKT){
                const syx_data_packet *p=(const syx_data_packet*)m;
                long block=((long)p->block[0]<<7)|p->block[1];
                if(block!=cur_block){
                    if(cur_block>=0){ if(cur_pk<min_pk)min_pk=cur_pk; if(cur_pk>max_pk)max_pk=cur_pk; }
                    if(first_block<0){ first_block=block; seq0=p->seq; }
                    cur_block=block; cur_pk=0; nblocks++;
                }
                if(block==first_block) seqN=p->seq;
                cur_pk++;
                decode_payload(dec,&dpos,p->payload,SYX_ENC_PAY);
            } else {
                decode_payload(dec,&dpos,m+hdr,mlen-hdr);  /* ELEK 8-in-7, actual length */
            }
            /* verify the per-packet transport checksum */
            if(pkt==SYX_PKT){
                if(have_ckbase){ if(syx_block_checksum(m, ckbase)==m[SYX_CKSUM_OFF]) pk_ok++; else pk_bad++; }
            } else {                                    /* legacy: b6,b7 = checksum nibbles */
                unsigned s=0; for(size_t q=before;q<dpos;q++) s+=dec[q];
                uint8_t C=legacy_packet_checksum(dev, m+LEGACY_NIB, s);
                if(((C>>4)&0xf)==m[LEGACY_CK_HI] && (C&0xf)==m[LEGACY_CK_LO]) pk_ok++; else pk_bad++;
            }
        } else {
            nmarker++;
            if(mlen>PK_MARKER_BASE){ ckbase=m[PK_MARKER_BASE]; have_ckbase=1; }   /* byte-125 seed */
            if(nmk<2){ mkl[nmk]=(int)(mlen<16?mlen:16); memcpy(mk[nmk],m,mkl[nmk]); nmk++; }
        }
        i=j+1;
    }
    if(cur_block>=0){ if(cur_pk<min_pk)min_pk=cur_pk; if(cur_pk>max_pk)max_pk=cur_pk; }

    size_t e=0; container_type c=CT_NONE;
    if(preele){ c=CT_PREELE; e=0; }                    /* no magic; container starts at byte 0 */
    else { for(; e+4<=dpos; e++){ c=container_of(dec+e); if(c!=CT_NONE) break; }
           if(c==CT_NONE) e=0; }

    if(ts){
        ts->file_size=fsz; ts->nmsg=nmsg; ts->ndata=ndata; ts->nmarker=nmarker;
        ts->decoded=dpos; ts->pkt_body=pkt; ts->hdr=hdr; ts->pay=pay;
        ts->pkt_ck_ok=pk_ok; ts->pkt_ck_bad=pk_bad;
        ts->nblocks=nblocks; ts->min_pk=(min_pk==(1<<30))?0:min_pk; ts->max_pk=max_pk;
        ts->first_block=first_block; ts->seq0=seq0; ts->seqN=seqN;
        ts->nmarker_saved=nmk;
        for(int k=0;k<nmk;k++){ ts->marker_len[k]=mkl[k]; memcpy(ts->marker[k],mk[k],(size_t)mkl[k]); }
    }

    *dec_len = dpos; *magic_off = e; *ct = c;
    if(dev_out) *dev_out = dev;
    return dec;
}
