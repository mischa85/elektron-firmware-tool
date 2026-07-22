/* Elektron firmware protocol: SysEx transport, container formats, codec API. */
#ifndef FORMAT_H
#define FORMAT_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* ------------------------------- devices ---------------------------------- */
/* SysEx product id (byte 3 of every Elektron SysEx message). */
typedef enum {
    DEV_SIDSTATION     = 0x01,   /* no .syx OS (EPROM) */
    DEV_MACHINEDRUM    = 0x02,
    DEV_MONOMACHINE    = 0x03,
    DEV_TM1            = 0x04,   /* USB/MIDI interface */
    DEV_OCTATRACK      = 0x05,
    DEV_ANALOG_FOUR    = 0x06,
    DEV_ANALOG_RYTM    = 0x07,
    DEV_ANALOG_HEAT    = 0x08,
    DEV_ANALOG_DRIVE   = 0x09,
    DEV_DIGITAKT       = 0x0a,
    DEV_ANALOG_FOUR_II = 0x0b,
    DEV_ANALOG_RYTM_II = 0x0c,
    DEV_DIGITONE       = 0x0d,
    DEV_ANALOG_HEAT_II = 0x0e,
    DEV_MODEL_SAMPLES  = 0x0f,
    DEV_MODEL_CYCLES   = 0x11,
    DEV_ANALOG_HEAT_FX = 0x13,
    DEV_DIGITAKT_II    = 0x14,
    DEV_DIGITONE_II    = 0x15,
    DEV_SYNTAKT        = 0x16,
    /* 0x00 = Turbo MIDI negotiation; 0x10/0x12 unassigned */
} elektron_device;

/* ------------------------------- transport -------------------------------- */
/* Block-streaming SysEx transfer, each message wrapped in F0..F7:
 *   start marker (14B body)  : 00 20 3C dev 00 7F 01 <7B info>
 *   data packet  (126B body) : 00 20 3C dev 00 7E blk[2] seq <116B 8-in-7> cksum
 *   end marker   (14B body)  : 00 20 3C dev 00 7F 02 <7B info>
 * The 116B payload is 8-in-7 (14 full groups + a partial => 101 decoded bytes). */

/* Elektron manufacturer id: first 3 bytes of every message body. */
enum { SYX_MFR_0 = 0x00, SYX_MFR_1 = 0x20, SYX_MFR_2 = 0x3C };
#define SYX_MFR_INIT { SYX_MFR_0, SYX_MFR_1, SYX_MFR_2 }

/* Command byte (body[5]). */
enum { SYX_CMD_DATA = 0x7E, SYX_CMD_MARKER = 0x7F };
/* Marker kind (body[6] when cmd == SYX_CMD_MARKER). */
enum { MARKER_START = 0x01, MARKER_END = 0x02 };

/* SysEx framing + 7-bit-data constants. */
enum {
    SYX_START      = 0xF0,   /* SysEx start byte                              */
    SYX_END        = 0xF7,   /* SysEx end byte                               */
    SYX_MASK7      = 0x7F,   /* 7-bit data mask (all SysEx data bytes)        */
    SYX_HIGH_BIT   = 0x80,   /* MSB carried out-of-band by 8-in-7            */
    SYX_7IN8_GROUP = 7,      /* data bytes per 8-in-7 group (1 MSB + 7 data)  */
    SYX_PREAMBLE   = 8,      /* transport preamble: [size:4][checksum:4]      */
};

/* Packet geometry (all counts are body bytes, i.e. between F0 and F7). */
enum {
    SYX_PKT         = 126,  /* data-packet body size                         */
    SYX_HDR         = 9,    /* header before payload (mfr..seq)              */
    SYX_ENC_PAY     = 116,  /* 8-in-7 encoded payload bytes                  */
    SYX_DEC_PER_PKT = 101,  /* decoded bytes carried by one packet           */
    SYX_CKSUM_OFF   = 125,  /* body offset of the per-packet checksum        */
    SYX_MARKER      = 14,   /* marker body size                             */
    SYX_MARKER_INFO = 7,    /* marker info bytes (body[7..13])              */
    SYX_BLOCK_PKTS  = 128,  /* packets per block (seq 0..127)               */
};

/* Field offsets within a data-packet body (shared by decoder/encoder). */
enum {
    PK_DEV = 3, PK_CMD = 5, PK_BLOCK = 6, PK_SEQ = 8, PK_PAYLOAD = 9,
    PK_MARKER_KIND = 6,       /* marker body[6]: MARKER_START / MARKER_END           */
    PK_MARKER_BASE = 7,       /* start-marker info[0]: the checksum 'base' seed */
    /* the byte-125 checksum covers body[PK_BLOCK .. SYX_CKSUM_OFF-1] */
    SYX_CKSUM_SPAN = SYX_CKSUM_OFF - PK_BLOCK,   /* = 119 bytes */
};

/* Byte-accurate view of a data-packet body (offsets 0..125, no F0/F7). */
typedef struct __attribute__((packed)) {
    uint8_t mfr[3];                 /* 00 20 3C  Elektron manufacturer id     */
    uint8_t device;                 /* elektron_device                        */
    uint8_t reserved;               /* 00                                     */
    uint8_t command;                /* SYX_CMD_DATA (0x7E)                     */
    uint8_t block[2];               /* 14-bit block number, big-endian        */
    uint8_t seq;                    /* packet index within the block (0..127) */
    uint8_t payload[SYX_ENC_PAY];   /* 8-in-7 encoded (=101 decoded bytes)    */
    uint8_t checksum;               /* per-packet checksum                    */
} syx_data_packet;

/* Byte-accurate view of a start/end marker body (offsets 0..13, no F0/F7). */
typedef struct __attribute__((packed)) {
    uint8_t mfr[3];                 /* 00 20 3C                               */
    uint8_t device;                 /* elektron_device                        */
    uint8_t reserved;               /* 00                                     */
    uint8_t command;                /* SYX_CMD_MARKER (0x7F)                   */
    uint8_t kind;                   /* MARKER_START (0x01) / MARKER_END (0x02) */
    uint8_t info[SYX_MARKER_INFO];  /* transfer length / block count / cksum  */
} syx_marker;

_Static_assert(sizeof(syx_data_packet) == SYX_PKT,    "syx_data_packet must be 126 bytes");
_Static_assert(sizeof(syx_marker)      == SYX_MARKER, "syx_marker must be 14 bytes");

/* ------------------------------- containers ------------------------------- */
typedef enum { CT_NONE, CT_ELE3, CT_ELE2, CT_ELEK, CT_AD, CT_PREELE } container_type;

/* All container fields are big-endian. */
enum {   /* ELE3: multi-section table */
    ELE3_BUILD_OFF = 0x07, ELE3_VERSION_OFF = 0x13,
    ELE3_COUNT_OFF = 0x1C, ELE3_TABLE_OFF = 0x20,
    ELE3_ENTRY_SZ = 16, ELE3_MAX_SECTIONS = 64,
};
enum {   /* ELE2 / ELEK: single OS section */
    ELE2_BUILD_OFF = 0x04, ELE2_VERSION_OFF = 0x0F, ELE2_DEST_OFF = 0x14, ELE2_SECT_OFF = 0x18,
    ELEK_BUILD_OFF = 0x04, ELEK_VERSION_OFF = 0x0D, ELEK_SECT_OFF = 0x12,
    ELEK_PKT = 86, ELEK_DEC_PKT = 63,   /* 8-in-7 data-packet body / decoded bytes */
};
enum {   /* AD (Analog Drive): 16-byte header + raw uncompressed image */
    AD_LEN_OFF = 0x04, AD_CRC_OFF = 0x08, AD_IMG_OFF = 0x10,
};
enum {   /* pre-ELE (Machinedrum/Monomachine): 2+7+7 transport, [size][sum] aPLib sections */
    PREELE_PKT       = 110,       /* data-packet body size                            */
    LEGACY_THDR      = 14,        /* legacy (pre-ELE/ELEK) transport header size       */
    PREELE_DEC_PKT   = 64,        /* decoded bytes carried by one data packet          */
    PREELE_COUNTER   = 0x4000,    /* per-packet counter S = base + decoded byte offset */
    PREELE_SECT_HDR  = 8,         /* section header: [u32 comp_size BE][u32 byte-sum BE]*/
    PREELE_MIN_SECT  = 16,        /* smallest plausible section stream                 */
};
enum {   /* legacy (pre-ELE / ELEK) data-packet body field offsets */
    LEGACY_CK_HI = 6, LEGACY_CK_LO = 7,   /* per-packet checksum nibbles (b6,b7) */
    LEGACY_NIB   = 8,                     /* 6 counter nibbles b8..b13           */
};

typedef struct { uint32_t id, offset, comp_len, dest; } ele3_section;

/* --------------------------------- codec ---------------------------------- */
enum {
    APLIB_OFFSET_BIAS   = 767,     /* off = rawoff - BIAS; rawoff == BIAS -> end marker */
    APLIB_REUSE_GAMMA   = 2,       /* gamma value selecting last-offset reuse (R0) */
    APLIB_FAR_THRESHOLD = 3328,    /* off > this: +1 length bonus, min match 3 */
    APLIB_MIN_MATCH     = 2,       /* min match length (3 when off > FAR_THRESHOLD) */
    APLIB_SECT_HDR      = 8,       /* section-header bytes before the stream */
    APLIB_LIT_BITS      = 9,       /* cost of a literal (1 control + 8 data) */
};

/* Codec operates on a section: an 8-byte header followed by the compressed
 * stream (src/out point at the header; the codec skips it). allow_trunc returns
 * partial output on input exhaustion. Both return length or (size_t)-1. */
size_t ap_depack(const uint8_t *src, size_t srclen, uint8_t *out, size_t outcap, int allow_trunc);
size_t ap_pack(const uint8_t *data, size_t len, uint8_t *out, size_t outcap);

/* Transport statistics gathered during decode, for reporting. */
typedef struct {
    size_t file_size, nmsg, ndata, nmarker, decoded;
    size_t pkt_body, hdr, pay;
    size_t pkt_ck_ok, pkt_ck_bad;      /* per-packet transport checksum verification */
    int nblocks, min_pk, max_pk;
    long first_block, seq0, seqN;
    uint8_t marker[2][16]; int marker_len[2], nmarker_saved;
} transport_stats;

/* Decode the SysEx transport into a malloc'd stream (preamble + container;
 * caller frees). Sets dec_len, magic_off (container start), ct and dev. If ts is
 * non-NULL it is filled with statistics for reporting. */
uint8_t *syx_transport_decode(const uint8_t *buf, size_t fsz, size_t *dec_len,
                              size_t *magic_off, container_type *ct, uint8_t *dev,
                              transport_stats *ts);

/* Encode preamble+container into a malloc'd .syx (caller frees), sets out_len. */
uint8_t *syx_encode(const uint8_t *container, size_t clen, uint8_t dev,
                    const uint8_t preamble[SYX_PREAMBLE], uint8_t base,
                    const uint8_t marker_info[SYX_MARKER_INFO], size_t *out_len, int verbose);

/* Encode a pre-ELE (Machinedrum/Monomachine) container into a malloc'd .syx via
 * the 2+7+7 word-packed transport (caller frees), sets out_len. */
uint8_t *preele_encode(const uint8_t *container, size_t clen, uint8_t dev, size_t *out_len, int verbose);

/* Encode an ELEK (Octatrack) container into a malloc'd .syx via the 8-in-7
 * transport (caller frees), sets out_len. */
uint8_t *elek_encode(const uint8_t *container, size_t clen, uint8_t dev, size_t *out_len, int verbose);

uint8_t syx_block_checksum(const uint8_t *body, uint8_t base);
uint32_t syx_content_checksum(const uint8_t *container, size_t clen);
uint32_t crc32_calc(const uint8_t *d, size_t n);   /* standard CRC-32 (AD image) */

/* HMAC-SHA256 content digest: out = HMAC(key, container[0:len]). */
void syx_content_digest(const uint8_t key[32], const uint8_t *container, size_t len, uint8_t out[32]);

enum { ELEKTRON_KEY_STR_MAX = 64 };   /* max length of the key-derivation string */

/* Derive the device's HMAC key from decompressed firmware bytes: locate the
 * key-material block, compute a candidate key, and accept it only if HMAC(key,
 * msg[0:msglen]) equals expect[32]. On success fills key[32] (and, if sbuf!=NULL,
 * the derivation string) and returns 1; returns 0 if no candidate verifies. */
int elektron_extract_key(const uint8_t *fw, size_t fwlen,
                         const uint8_t *msg, size_t msglen, const uint8_t expect[32],
                         uint8_t key[32], char *sbuf, size_t scap);

/* First SysEx message's device id (byte 3), or 0. */
uint8_t elektron_peek_device(const uint8_t *buf, size_t fsz);

/* ------------------------------- helpers ---------------------------------- */
static inline uint32_t be32(const uint8_t *p){
    return ((uint32_t)p[0]<<24)|(p[1]<<16)|(p[2]<<8)|p[3];
}

static inline container_type container_of(const uint8_t *p){
    if(!memcmp(p,"ELE3",4)) return CT_ELE3;
    if(!memcmp(p,"ELE2",4)) return CT_ELE2;
    if(!memcmp(p,"ELEK",4)) return CT_ELEK;
    if(p[0]=='A'&&p[1]=='D'&&p[2]==0x0f&&p[3]==0x00) return CT_AD;   /* Analog Drive */
    return CT_NONE;
}

static inline ele3_section ele3_get_section(const uint8_t *ele3, uint32_t idx){
    const uint8_t *e = ele3 + ELE3_TABLE_OFF + idx*ELE3_ENTRY_SZ;
    ele3_section s = { be32(e), be32(e+4), be32(e+8), be32(e+12) };
    return s;
}

/* Legacy (pre-ELE / ELEK) per-packet checksum: sum of the decoded payload bytes
 * plus a device-specific term over the 6 counter nibbles (b8..b13). */
static inline uint8_t legacy_packet_checksum(uint8_t dev, const uint8_t nib[6], unsigned payload_sum){
    unsigned s = payload_sum;
    if(dev==DEV_OCTATRACK) s += (nib[1]&7) + nib[3] + nib[5] + ((nib[2]+nib[4])<<4);
    else                   s += nib[1] + (nib[2]<<4) + nib[3] + ((nib[4]&0x0C)<<4);
    return (uint8_t)(s & 0xff);
}

static inline const char *elektron_device_name(uint8_t id){
    switch(id){
        case DEV_SIDSTATION:     return "SidStation";
        case DEV_MACHINEDRUM:    return "Machinedrum";
        case DEV_MONOMACHINE:    return "Monomachine";
        case DEV_TM1:            return "TM-1";
        case DEV_OCTATRACK:      return "Octatrack";
        case DEV_ANALOG_FOUR:    return "Analog Four / Analog Keys";
        case DEV_ANALOG_RYTM:    return "Analog Rytm";
        case DEV_ANALOG_HEAT:    return "Analog Heat";
        case DEV_ANALOG_DRIVE:   return "Analog Drive";
        case DEV_DIGITAKT:       return "Digitakt";
        case DEV_ANALOG_FOUR_II: return "Analog Four MKII";
        case DEV_ANALOG_RYTM_II: return "Analog Rytm MKII";
        case DEV_DIGITONE:       return "Digitone / Digitone Keys";
        case DEV_ANALOG_HEAT_II: return "Analog Heat MKII";
        case DEV_MODEL_SAMPLES:  return "Model:Samples";
        case DEV_MODEL_CYCLES:   return "Model:Cycles";
        case DEV_ANALOG_HEAT_FX: return "Analog Heat +FX";
        case DEV_DIGITAKT_II:    return "Digitakt II";
        case DEV_DIGITONE_II:    return "Digitone II";
        case DEV_SYNTAKT:        return "Syntakt";
        default:                 return "unknown";
    }
}

static inline const char *elektron_section_name(uint32_t id){
    switch(id){
        case 1:  return "FPGA";
        case 2:  return "DSP";
        case 3:  return "MAIN OS";
        case 4:  return "updater";
        case 5:  return "meta";
        case 6:  return "boot";
        case 7:  return "blob";
        default: return "?";
    }
}

/* pre-ELE sections carry no type/id, so classify by a leading content signature;
 * unmatched sections are data banks. Coarse by design (no finer type in the file). */
static inline const char *elektron_preele_section_name(const uint8_t *d, size_t n){
    #define SIG(name, ...) { {__VA_ARGS__}, sizeof((uint8_t[]){__VA_ARGS__}), name }
    static const struct { uint8_t sig[3]; uint8_t len; const char *name; } tbl[] = {
        SIG("MAIN OS", 0x2e,0x7c),        /* CPU code image   */
        SIG("DSP",     0x03,0x00,0x00),   /* DSP loader block */
    };
    #undef SIG
    for(size_t s=0;s<sizeof tbl/sizeof tbl[0];s++)
        if(n>=tbl[s].len && !memcmp(d, tbl[s].sig, tbl[s].len)) return tbl[s].name;
    return "data";
}

#endif /* FORMAT_H */
