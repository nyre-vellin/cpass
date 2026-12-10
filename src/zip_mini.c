#define _POSIX_C_SOURCE 200809L

#include "zip_mini.h"
#include "runtime.h"
#include <errno.h>
#include <limits.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ZIP_LFH_SIG        0x04034B50U
#define ZIP_CDH_SIG        0x02014B50U
#define ZIP_EOCD_SIG       0x06054B50U
#define ZIP_LFH_FIXED_LEN  30U
#define ZIP_CDH_FIXED_LEN  46U
#define ZIP_EOCD_FIXED_LEN 22U
#define ZIP_MAX_COMMENT    65535U
#define ZIP_METHOD_STORE   0U
#define ZIP_METHOD_DEFLATE 8U

#define HUFF_MAX_BITS 15U
#define HUFF_MAX_SYMS 288U

static void zip_set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0U) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* ---------------- IEEE 802.3 CRC-32 ---------------- */

static const uint32_t CRC32_TABLE[256] = {
    0x00000000U, 0x77073096U, 0xEE0E612CU, 0x990951BAU, 0x076DC419U, 0x706AF48FU, 0xE963A535U, 0x9E6495A3U,
    0x0EDB8832U, 0x79DCB8A4U, 0xE0D5E91EU, 0x97D2D988U, 0x09B64C2BU, 0x7EB17CBDU, 0xE7B82D07U, 0x90BF1D91U,
    0x1DB71064U, 0x6AB020F2U, 0xF3B97148U, 0x84BE41DEU, 0x1ADAD47DU, 0x6DDDE4EBU, 0xF4D4B551U, 0x83D385C7U,
    0x136C9856U, 0x646BA8C0U, 0xFD62F97AU, 0x8A65C9ECU, 0x14015C4FU, 0x63066CD9U, 0xFA0F3D63U, 0x8D080DF5U,
    0x3B6E20C8U, 0x4C69105EU, 0xD56041E4U, 0xA2677172U, 0x3C03E4D1U, 0x4B04D447U, 0xD20D85FDU, 0xA50AB56BU,
    0x35B5A8FAU, 0x42B2986CU, 0xDBBBC9D6U, 0xACBCF940U, 0x32D86CE3U, 0x45DF5C75U, 0xDCD60DCFU, 0xABD13D59U,
    0x26D930ACU, 0x51DE003AU, 0xC8D75180U, 0xBFD06116U, 0x21B4F4B5U, 0x56B3C423U, 0xCFBA9599U, 0xB8BDA50FU,
    0x2802B89EU, 0x5F058808U, 0xC60CD9B2U, 0xB10BE924U, 0x2F6F7C87U, 0x58684C11U, 0xC1611DABU, 0xB6662D3DU,
    0x76DC4190U, 0x01DB7106U, 0x98D220BCU, 0xEFD5102AU, 0x71B18589U, 0x06B6B51FU, 0x9FBFE4A5U, 0xE8B8D433U,
    0x7807C9A2U, 0x0F00F934U, 0x9609A88EU, 0xE10E9818U, 0x7F6A0DBBU, 0x086D3D2DU, 0x91646C97U, 0xE6635C01U,
    0x6B6B51F4U, 0x1C6C6162U, 0x856530D8U, 0xF262004EU, 0x6C0695EDU, 0x1B01A57BU, 0x8208F4C1U, 0xF50FC457U,
    0x65B0D9C6U, 0x12B7E950U, 0x8BBEB8EAU, 0xFCB9887CU, 0x62DD1DDFU, 0x15DA2D49U, 0x8CD37CF3U, 0xFBD44C65U,
    0x4DB26158U, 0x3AB551CEU, 0xA3BC0074U, 0xD4BB30E2U, 0x4ADFA541U, 0x3DD895D7U, 0xA4D1C46DU, 0xD3D6F4FBU,
    0x4369E96AU, 0x346ED9FCU, 0xAD678846U, 0xDA60B8D0U, 0x44042D73U, 0x33031DE5U, 0xAA0A4C5FU, 0xDD0D7CC9U,
    0x5005713CU, 0x270241AAU, 0xBE0B1010U, 0xC90C2086U, 0x5768B525U, 0x206F85B3U, 0xB966D409U, 0xCE61E49FU,
    0x5EDEF90EU, 0x29D9C998U, 0xB0D09822U, 0xC7D7A8B4U, 0x59B33D17U, 0x2EB40D81U, 0xB7BD5C3BU, 0xC0BA6CADU,
    0xEDB88320U, 0x9ABFB3B6U, 0x03B6E20CU, 0x74B1D29AU, 0xEAD54739U, 0x9DD277AFU, 0x04DB2615U, 0x73DC1683U,
    0xE3630B12U, 0x94643B84U, 0x0D6D6A3EU, 0x7A6A5AA8U, 0xE40ECF0BU, 0x9309FF9DU, 0x0A00AE27U, 0x7D079EB1U,
    0xF00F9344U, 0x8708A3D2U, 0x1E01F268U, 0x6906C2FEU, 0xF762575DU, 0x806567CBU, 0x196C3671U, 0x6E6B06E7U,
    0xFED41B76U, 0x89D32BE0U, 0x10DA7A5AU, 0x67DD4ACCU, 0xF9B9DF6FU, 0x8EBEEFF9U, 0x17B7BE43U, 0x60B08ED5U,
    0xD6D6A3E8U, 0xA1D1937EU, 0x38D8C2C4U, 0x4FDFF252U, 0xD1BB67F1U, 0xA6BC5767U, 0x3FB506DDU, 0x48B2364BU,
    0xD80D2BDAU, 0xAF0A1B4CU, 0x36034AF6U, 0x41047A60U, 0xDF60EFC3U, 0xA867DF55U, 0x316E8EEFU, 0x4669BE79U,
    0xCB61B38CU, 0xBC66831AU, 0x256FD2A0U, 0x5268E236U, 0xCC0C7795U, 0xBB0B4703U, 0x220216B9U, 0x5505262FU,
    0xC5BA3BBEU, 0xB2BD0B28U, 0x2BB45A92U, 0x5CB36A04U, 0xC2D7FFA7U, 0xB5D0CF31U, 0x2CD99E8BU, 0x5BDEAE1DU,
    0x9B64C2B0U, 0xEC63F226U, 0x756AA39CU, 0x026D930AU, 0x9C0906A9U, 0xEB0E363FU, 0x72076785U, 0x05005713U,
    0x95BF4A82U, 0xE2B87A14U, 0x7BB12BAEU, 0x0CB61B38U, 0x92D28E9BU, 0xE5D5BE0DU, 0x7CDCEFB7U, 0x0BDBDF21U,
    0x86D3D2D4U, 0xF1D4E242U, 0x68DDB3F8U, 0x1FDA836EU, 0x81BE16CDU, 0xF6B9265BU, 0x6FB077E1U, 0x18B74777U,
    0x88085AE6U, 0xFF0F6A70U, 0x66063BCAU, 0x11010B5CU, 0x8F659EFFU, 0xF862AE69U, 0x616BFFD3U, 0x166CCF45U,
    0xA00AE278U, 0xD70DD2EEU, 0x4E048354U, 0x3903B3C2U, 0xA7672661U, 0xD06016F7U, 0x4969474DU, 0x3E6E77DBU,
    0xAED16A4AU, 0xD9D65ADCU, 0x40DF0B66U, 0x37D83BF0U, 0xA9BCAE53U, 0xDEBB9EC5U, 0x47B2CF7FU, 0x30B5FFE9U,
    0xBDBDF21CU, 0xCABAC28AU, 0x53B39330U, 0x24B4A3A6U, 0xBAD03605U, 0xCDD70693U, 0x54DE5729U, 0x23D967BFU,
    0xB3667A2EU, 0xC4614AB8U, 0x5D681B02U, 0x2A6F2B94U, 0xB40BBE37U, 0xC30C8EA1U, 0x5A05DF1BU, 0x2D02EF8DU
};

uint32_t zip_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    if (!data && len > 0U) {
        return 0U;
    }
    for (size_t i = 0U; i < len; i++) {
        crc = CRC32_TABLE[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFU;
}

/* ---------------- Pure-C11 RFC 1951 Inflate ---------------- */

typedef struct {
    const uint8_t *src;
    size_t         len;
    size_t         pos;
    uint32_t       bitbuf;
    unsigned int   bitcnt;
} BitReader;

typedef struct {
    uint16_t count[HUFF_MAX_BITS + 1U];
    uint16_t symbol[HUFF_MAX_SYMS];
} HuffTree;

typedef struct {
    uint8_t *buf;
    size_t   used;
    size_t   cap;
    size_t   max_out;
} InflateOut;

static bool br_ensure(BitReader *br, unsigned int n) {
    while (br->bitcnt < n) {
        if (br->pos >= br->len) {
            return false;
        }
        br->bitbuf |= ((uint32_t)br->src[br->pos++]) << br->bitcnt;
        br->bitcnt += 8U;
    }
    return true;
}

static bool br_read_bits(BitReader *br, unsigned int n, uint32_t *out) {
    if (n == 0U) {
        *out = 0U;
        return true;
    }
    if (!br_ensure(br, n)) {
        return false;
    }
    *out = br->bitbuf & ((1U << n) - 1U);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return true;
}

static void br_align_byte(BitReader *br) {
    unsigned int drop = br->bitcnt & 7U;
    br->bitbuf >>= drop;
    br->bitcnt -= drop;
    size_t whole_bytes = (size_t)(br->bitcnt / 8U);
    br->pos -= whole_bytes;
    br->bitbuf = 0U;
    br->bitcnt = 0U;
}

static bool huff_construct(HuffTree *t, const uint8_t *lengths, size_t num_syms) {
    if (num_syms > HUFF_MAX_SYMS) {
        return false;
    }
    memset(t, 0, sizeof(*t));
    for (size_t i = 0U; i < num_syms; i++) {
        if (lengths[i] > HUFF_MAX_BITS) {
            return false;
        }
        t->count[lengths[i]]++;
    }

    int left = 1;
    for (unsigned int len = 1U; len <= HUFF_MAX_BITS; len++) {
        left <<= 1;
        left -= (int)t->count[len];
        if (left < 0) {
            return false;
        }
    }

    uint16_t offs[HUFF_MAX_BITS + 1U];
    memset(offs, 0, sizeof(offs));
    for (unsigned int len = 1U; len < HUFF_MAX_BITS; len++) {
        offs[len + 1U] = (uint16_t)(offs[len] + t->count[len]);
    }

    for (size_t sym = 0U; sym < num_syms; sym++) {
        uint8_t l = lengths[sym];
        if (l != 0U) {
            t->symbol[offs[l]++] = (uint16_t)sym;
        }
    }
    return true;
}

static bool huff_decode(BitReader *br, const HuffTree *t, int *out_sym) {
    int code = 0;
    int first = 0;
    int index = 0;
    for (unsigned int len = 1U; len <= HUFF_MAX_BITS; len++) {
        uint32_t bit = 0U;
        if (!br_read_bits(br, 1U, &bit)) {
            return false;
        }
        code |= (int)bit;
        int count = (int)t->count[len];
        if (code - count < first) {
            *out_sym = (int)t->symbol[(size_t)(index + (code - first))];
            return true;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return false;
}

static bool out_ensure(InflateOut *out, size_t need) {
    if (need > out->max_out - out->used) {
        return false;
    }
    size_t target = out->used + need;
    if (target <= out->cap && out->buf != NULL) {
        return true;
    }
    size_t new_cap = (out->cap == 0U) ? 4096U : out->cap;
    while (new_cap < target) {
        if (new_cap > out->max_out / 2U) {
            new_cap = out->max_out;
            break;
        }
        new_cap *= 2U;
    }
    if (new_cap > out->max_out) {
        new_cap = out->max_out;
    }
    if (new_cap < target) {
        new_cap = target;
    }

    uint8_t *next = sodium_malloc(new_cap + 1U);
    if (!next) {
        return false;
    }
    if (out->buf && out->used > 0U) {
        memcpy(next, out->buf, out->used);
    }
    lockfast_secret_free(out->buf);
    out->buf = next;
    out->cap = new_cap;
    return true;
}

static bool inflate_codes(BitReader *br,
                          const HuffTree *lit_tree,
                          const HuffTree *dist_tree,
                          InflateOut *out) {
    static const uint16_t len_base[29] = {
        3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 13U,
        15U, 17U, 19U, 23U, 27U, 31U, 35U, 43U, 51U, 59U,
        67U, 83U, 99U, 115U, 131U, 163U, 195U, 227U, 258U
    };
    static const uint8_t len_extra[29] = {
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U, 1U,
        1U, 1U, 2U, 2U, 2U, 2U, 3U, 3U, 3U, 3U,
        4U, 4U, 4U, 4U, 5U, 5U, 5U, 5U, 0U
    };
    static const uint16_t dist_base[30] = {
        1U, 2U, 3U, 4U, 5U, 7U, 9U, 13U, 17U, 25U,
        33U, 49U, 65U, 97U, 129U, 193U, 257U, 385U, 513U, 769U,
        1025U, 1537U, 2049U, 3073U, 4097U, 6145U, 8193U, 12289U, 16385U, 24577U
    };
    static const uint8_t dist_extra[30] = {
        0U, 0U, 0U, 0U, 1U, 1U, 2U, 2U, 3U, 3U,
        4U, 4U, 5U, 5U, 6U, 6U, 7U, 7U, 8U, 8U,
        9U, 9U, 10U, 10U, 11U, 11U, 12U, 12U, 13U, 13U
    };

    for (;;) {
        int sym = 0;
        if (!huff_decode(br, lit_tree, &sym)) {
            return false;
        }
        if (sym < 256) {
            if (!out_ensure(out, 1U)) {
                return false;
            }
            out->buf[out->used++] = (uint8_t)sym;
        } else if (sym == 256) {
            return true;
        } else {
            if (sym > 285) {
                return false;
            }
            size_t lidx = (size_t)(sym - 257);
            uint32_t lextra = 0U;
            if (!br_read_bits(br, len_extra[lidx], &lextra)) {
                return false;
            }
            size_t match_len = (size_t)len_base[lidx] + (size_t)lextra;

            int dsym = 0;
            if (!huff_decode(br, dist_tree, &dsym) || dsym < 0 || dsym >= 30) {
                return false;
            }
            uint32_t dextra = 0U;
            if (!br_read_bits(br, dist_extra[dsym], &dextra)) {
                return false;
            }
            size_t dist = (size_t)dist_base[dsym] + (size_t)dextra;
            if (dist == 0U || dist > out->used) {
                return false;
            }
            if (!out_ensure(out, match_len)) {
                return false;
            }
            for (size_t k = 0U; k < match_len; k++) {
                out->buf[out->used] = out->buf[out->used - dist];
                out->used++;
            }
        }
    }
}

static bool inflate_fixed_block(BitReader *br, InflateOut *out) {
    uint8_t lit_lens[288];
    uint8_t dist_lens[32];
    for (size_t i = 0U; i <= 143U; i++) {
        lit_lens[i] = 8U;
    }
    for (size_t i = 144U; i <= 255U; i++) {
        lit_lens[i] = 9U;
    }
    for (size_t i = 256U; i <= 279U; i++) {
        lit_lens[i] = 7U;
    }
    for (size_t i = 280U; i <= 287U; i++) {
        lit_lens[i] = 8U;
    }
    memset(dist_lens, 5U, sizeof(dist_lens));

    HuffTree lit_tree;
    HuffTree dist_tree;
    if (!huff_construct(&lit_tree, lit_lens, sizeof(lit_lens)) ||
        !huff_construct(&dist_tree, dist_lens, sizeof(dist_lens))) {
        return false;
    }
    return inflate_codes(br, &lit_tree, &dist_tree, out);
}

static bool inflate_dynamic_block(BitReader *br, InflateOut *out) {
    static const uint8_t cl_order[19] = {
        16U, 17U, 18U, 0U, 8U, 7U, 9U, 6U, 10U, 5U,
        11U, 4U, 12U, 3U, 13U, 2U, 14U, 1U, 15U
    };

    uint32_t hlit_raw = 0U;
    uint32_t hdist_raw = 0U;
    uint32_t hclen_raw = 0U;
    if (!br_read_bits(br, 5U, &hlit_raw) ||
        !br_read_bits(br, 5U, &hdist_raw) ||
        !br_read_bits(br, 4U, &hclen_raw)) {
        return false;
    }

    size_t nlit = (size_t)hlit_raw + 257U;
    size_t ndist = (size_t)hdist_raw + 1U;
    size_t ncl = (size_t)hclen_raw + 4U;
    if (nlit > 286U || ndist > 32U || ncl > 19U) {
        return false;
    }

    uint8_t cl_lens[19];
    memset(cl_lens, 0, sizeof(cl_lens));
    for (size_t i = 0U; i < ncl; i++) {
        uint32_t v = 0U;
        if (!br_read_bits(br, 3U, &v)) {
            return false;
        }
        cl_lens[cl_order[i]] = (uint8_t)v;
    }

    HuffTree cl_tree;
    if (!huff_construct(&cl_tree, cl_lens, sizeof(cl_lens))) {
        return false;
    }

    uint8_t lengths[286U + 32U];
    memset(lengths, 0, sizeof(lengths));
    size_t total_lens = nlit + ndist;
    size_t idx = 0U;
    while (idx < total_lens) {
        int sym = 0;
        if (!huff_decode(br, &cl_tree, &sym)) {
            return false;
        }
        if (sym < 16) {
            lengths[idx++] = (uint8_t)sym;
        } else {
            uint8_t rep_val = 0U;
            size_t rep_cnt = 0U;
            uint32_t extra = 0U;
            if (sym == 16) {
                if (idx == 0U || !br_read_bits(br, 2U, &extra)) {
                    return false;
                }
                rep_val = lengths[idx - 1U];
                rep_cnt = 3U + (size_t)extra;
            } else if (sym == 17) {
                if (!br_read_bits(br, 3U, &extra)) {
                    return false;
                }
                rep_val = 0U;
                rep_cnt = 3U + (size_t)extra;
            } else if (sym == 18) {
                if (!br_read_bits(br, 7U, &extra)) {
                    return false;
                }
                rep_val = 0U;
                rep_cnt = 11U + (size_t)extra;
            } else {
                return false;
            }

            if (rep_cnt > total_lens - idx) {
                return false;
            }
            for (size_t k = 0U; k < rep_cnt; k++) {
                lengths[idx++] = rep_val;
            }
        }
    }

    /* End-of-block symbol (256) must have a valid code length */
    if (lengths[256] == 0U) {
        return false;
    }

    HuffTree lit_tree;
    HuffTree dist_tree;
    if (!huff_construct(&lit_tree, lengths, nlit) ||
        !huff_construct(&dist_tree, lengths + nlit, ndist)) {
        return false;
    }
    return inflate_codes(br, &lit_tree, &dist_tree, out);
}

bool zip_inflate_raw(const uint8_t *src,
                     size_t src_len,
                     size_t max_out_len,
                     uint8_t **out_buf,
                     size_t *out_len,
                     char *err_buf,
                     size_t err_cap) {
    if (!out_buf || !out_len || (!src && src_len > 0U) || max_out_len > ZIP_MINI_MAX_OUT_LEN) {
        zip_set_err(err_buf, err_cap, "Invalid arguments for DEFLATE inflate.");
        return false;
    }
    *out_buf = NULL;
    *out_len = 0U;

    BitReader br = {src, src_len, 0U, 0U, 0U};
    InflateOut out = {NULL, 0U, 0U, max_out_len};

    uint32_t bfinal = 0U;
    do {
        uint32_t btype = 0U;
        if (!br_read_bits(&br, 1U, &bfinal) || !br_read_bits(&br, 2U, &btype)) {
            lockfast_secret_free(out.buf);
            zip_set_err(err_buf, err_cap, "Truncated DEFLATE block header.");
            return false;
        }

        if (btype == 0U) {
            br_align_byte(&br);
            if (br.len - br.pos < 4U) {
                lockfast_secret_free(out.buf);
                zip_set_err(err_buf, err_cap, "Truncated DEFLATE stored block.");
                return false;
            }
            uint16_t len = read_le16(br.src + br.pos);
            uint16_t nlen = read_le16(br.src + br.pos + 2U);
            br.pos += 4U;
            if ((uint16_t)(len ^ nlen) != 0xFFFFU || (size_t)len > br.len - br.pos) {
                lockfast_secret_free(out.buf);
                zip_set_err(err_buf, err_cap, "Invalid DEFLATE stored block length.");
                return false;
            }
            if (len > 0U) {
                if (!out_ensure(&out, (size_t)len)) {
                    lockfast_secret_free(out.buf);
                    zip_set_err(err_buf, err_cap, "DEFLATE output exceeds maximum size limit.");
                    return false;
                }
                memcpy(out.buf + out.used, br.src + br.pos, (size_t)len);
                out.used += (size_t)len;
                br.pos += (size_t)len;
            }
        } else if (btype == 1U) {
            if (!inflate_fixed_block(&br, &out)) {
                lockfast_secret_free(out.buf);
                zip_set_err(err_buf, err_cap, "Malformed DEFLATE fixed Huffman block.");
                return false;
            }
        } else if (btype == 2U) {
            if (!inflate_dynamic_block(&br, &out)) {
                lockfast_secret_free(out.buf);
                zip_set_err(err_buf, err_cap, "Malformed DEFLATE dynamic Huffman block.");
                return false;
            }
        } else {
            lockfast_secret_free(out.buf);
            zip_set_err(err_buf, err_cap, "Reserved DEFLATE block type 3.");
            return false;
        }
    } while (bfinal == 0U);

    size_t unused_whole = (size_t)(br.bitcnt / 8U);
    if (br.pos - unused_whole != src_len) {
        lockfast_secret_free(out.buf);
        zip_set_err(err_buf, err_cap, "Unexpected trailing bytes after DEFLATE stream.");
        return false;
    }

    if (!out.buf) {
        out.buf = sodium_malloc(1U);
        if (!out.buf) {
            zip_set_err(err_buf, err_cap, "Out of locked memory.");
            return false;
        }
    }
    out.buf[out.used] = '\0';
    *out_buf = out.buf;
    *out_len = out.used;
    return true;
}

/* ---------------- ZIP Reader ---------------- */

static bool name_is_exact(const uint8_t *name, size_t name_len, const char *target) {
    size_t tlen = strlen(target);
    return (name_len == tlen) && (memcmp(name, target, tlen) == 0);
}

static bool zip_name_matches_suffix(const uint8_t *name,
                                    size_t name_len,
                                    const char *suffix_fallback) {
    if (!suffix_fallback || suffix_fallback[0] == '\0') {
        return false;
    }
    size_t slen = strlen(suffix_fallback);
    if (name_len >= slen && memcmp(name + (name_len - slen), suffix_fallback, slen) == 0) {
        return true;
    }
    if (suffix_fallback[0] == '/' && slen > 1U && name_len == slen - 1U &&
        memcmp(name, suffix_fallback + 1U, slen - 1U) == 0) {
        return true;
    }
    return false;
}

static const char *zip_default_suffix_fallback(const char *target) {
    if (strcmp(target, "data.json") == 0 || strcmp(target, "Proton Pass/data.json") == 0) {
        return "/data.json";
    }
    if (strcmp(target, "data.pgp") == 0 || strcmp(target, "Proton Pass/data.pgp") == 0) {
        return "/data.pgp";
    }
    return NULL;
}

typedef struct {
    bool     found;
    uint16_t gp_flags;
    uint16_t method;
    uint32_t crc32;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t lfh_offset;
} ZipCdEntry;

static bool zip_parse_eocd_and_cd(const uint8_t *zip_buf,
                                  size_t zip_len,
                                  size_t *out_eocd_off,
                                  uint16_t *out_entries_total,
                                  size_t *out_cd_cur,
                                  size_t *out_cd_end,
                                  char *err_buf,
                                  size_t err_cap) {
    if (zip_len < ZIP_EOCD_FIXED_LEN) {
        zip_set_err(err_buf, err_cap, "ZIP buffer too small.");
        return false;
    }

    size_t min_eocd = (zip_len > ZIP_MAX_COMMENT + ZIP_EOCD_FIXED_LEN)
                          ? (zip_len - ZIP_MAX_COMMENT - ZIP_EOCD_FIXED_LEN)
                          : 0U;
    bool eocd_found = false;
    size_t eocd_off = 0U;
    for (size_t pos = zip_len - ZIP_EOCD_FIXED_LEN;; pos--) {
        if (read_le32(zip_buf + pos) == ZIP_EOCD_SIG) {
            uint16_t cmt_len = read_le16(zip_buf + pos + 20U);
            if (pos + ZIP_EOCD_FIXED_LEN + (size_t)cmt_len == zip_len) {
                eocd_found = true;
                eocd_off = pos;
                break;
            }
        }
        if (pos == min_eocd) {
            break;
        }
    }
    if (!eocd_found) {
        zip_set_err(err_buf, err_cap, "ZIP End of Central Directory record not found.");
        return false;
    }

    uint16_t disk_num = read_le16(zip_buf + eocd_off + 4U);
    uint16_t cd_disk = read_le16(zip_buf + eocd_off + 6U);
    uint16_t entries_disk = read_le16(zip_buf + eocd_off + 8U);
    uint16_t entries_total = read_le16(zip_buf + eocd_off + 10U);
    uint32_t cd_size = read_le32(zip_buf + eocd_off + 12U);
    uint32_t cd_offset = read_le32(zip_buf + eocd_off + 16U);

    if (disk_num != 0U || cd_disk != 0U || entries_disk != entries_total ||
        entries_total == 0xFFFFU || cd_size == 0xFFFFFFFFU || cd_offset == 0xFFFFFFFFU) {
        zip_set_err(err_buf, err_cap, "Unsupported multi-disk or ZIP64 archive.");
        return false;
    }
    if ((size_t)cd_offset > eocd_off || (size_t)cd_size > eocd_off - (size_t)cd_offset) {
        zip_set_err(err_buf, err_cap, "Invalid ZIP Central Directory bounds.");
        return false;
    }

    *out_eocd_off = eocd_off;
    *out_entries_total = entries_total;
    *out_cd_cur = (size_t)cd_offset;
    *out_cd_end = (size_t)cd_offset + (size_t)cd_size;
    return true;
}

bool zip_has_entry(const uint8_t *zip_buf,
                   size_t zip_len,
                   const char *target_name,
                   const char *suffix_fallback) {
    if (!zip_buf || !target_name || target_name[0] == '\0') {
        return false;
    }

    size_t eocd_off = 0U;
    uint16_t entries_total = 0U;
    size_t cd_cur = 0U;
    size_t cd_end = 0U;
    if (!zip_parse_eocd_and_cd(zip_buf,
                               zip_len,
                               &eocd_off,
                               &entries_total,
                               &cd_cur,
                               &cd_end,
                               NULL,
                               0U)) {
        return false;
    }
    (void)eocd_off;

    bool matched = false;
    for (uint16_t i = 0U; i < entries_total; i++) {
        if (cd_end - cd_cur < ZIP_CDH_FIXED_LEN ||
            read_le32(zip_buf + cd_cur) != ZIP_CDH_SIG) {
            return false;
        }
        uint16_t name_len = read_le16(zip_buf + cd_cur + 28U);
        uint16_t extra_len = read_le16(zip_buf + cd_cur + 30U);
        uint16_t cmt_len = read_le16(zip_buf + cd_cur + 32U);
        size_t var_len = (size_t)name_len + (size_t)extra_len + (size_t)cmt_len;
        if (var_len > cd_end - cd_cur - ZIP_CDH_FIXED_LEN) {
            return false;
        }
        const uint8_t *name_ptr = zip_buf + cd_cur + ZIP_CDH_FIXED_LEN;
        if (!matched && memchr(name_ptr, '\0', name_len) == NULL &&
            (name_is_exact(name_ptr, name_len, target_name) ||
             zip_name_matches_suffix(name_ptr, name_len, suffix_fallback))) {
            matched = true;
        }
        cd_cur += ZIP_CDH_FIXED_LEN + var_len;
    }
    return matched;
}

bool zip_extract_file_locked(const uint8_t *zip_buf,
                             size_t zip_len,
                             const char *target_name,
                             uint8_t **out_buf,
                             size_t *out_len,
                             char *err_buf,
                             size_t err_cap) {
    if (!zip_buf || !target_name || target_name[0] == '\0' || !out_buf || !out_len) {
        zip_set_err(err_buf, err_cap, "Invalid arguments for ZIP extraction.");
        return false;
    }
    *out_buf = NULL;
    *out_len = 0U;

    size_t eocd_off = 0U;
    uint16_t entries_total = 0U;
    size_t cd_cur = 0U;
    size_t cd_end = 0U;
    if (!zip_parse_eocd_and_cd(zip_buf,
                               zip_len,
                               &eocd_off,
                               &entries_total,
                               &cd_cur,
                               &cd_end,
                               err_buf,
                               err_cap)) {
        return false;
    }

    const char *fallback_suffix = zip_default_suffix_fallback(target_name);
    ZipCdEntry exact_match;
    ZipCdEntry fallback_match;
    memset(&exact_match, 0, sizeof(exact_match));
    memset(&fallback_match, 0, sizeof(fallback_match));

    for (uint16_t i = 0U; i < entries_total; i++) {
        if (cd_end - cd_cur < ZIP_CDH_FIXED_LEN ||
            read_le32(zip_buf + cd_cur) != ZIP_CDH_SIG) {
            zip_set_err(err_buf, err_cap, "Corrupted ZIP Central Directory entry.");
            return false;
        }
        uint16_t gp_flags = read_le16(zip_buf + cd_cur + 8U);
        uint16_t method = read_le16(zip_buf + cd_cur + 10U);
        uint32_t crc = read_le32(zip_buf + cd_cur + 16U);
        uint32_t comp_sz = read_le32(zip_buf + cd_cur + 20U);
        uint32_t uncomp_sz = read_le32(zip_buf + cd_cur + 24U);
        uint16_t name_len = read_le16(zip_buf + cd_cur + 28U);
        uint16_t extra_len = read_le16(zip_buf + cd_cur + 30U);
        uint16_t cmt_len = read_le16(zip_buf + cd_cur + 32U);
        uint32_t lfh_off = read_le32(zip_buf + cd_cur + 42U);

        size_t var_len = (size_t)name_len + (size_t)extra_len + (size_t)cmt_len;
        if (var_len > cd_end - cd_cur - ZIP_CDH_FIXED_LEN) {
            zip_set_err(err_buf, err_cap, "Truncated ZIP Central Directory entry.");
            return false;
        }

        const uint8_t *name_ptr = zip_buf + cd_cur + ZIP_CDH_FIXED_LEN;
        if (memchr(name_ptr, '\0', name_len) == NULL) {
            if (!exact_match.found && name_is_exact(name_ptr, name_len, target_name)) {
                exact_match.found = true;
                exact_match.gp_flags = gp_flags;
                exact_match.method = method;
                exact_match.crc32 = crc;
                exact_match.comp_size = comp_sz;
                exact_match.uncomp_size = uncomp_sz;
                exact_match.lfh_offset = lfh_off;
            } else if (!fallback_match.found &&
                       zip_name_matches_suffix(name_ptr, name_len, fallback_suffix)) {
                fallback_match.found = true;
                fallback_match.gp_flags = gp_flags;
                fallback_match.method = method;
                fallback_match.crc32 = crc;
                fallback_match.comp_size = comp_sz;
                fallback_match.uncomp_size = uncomp_sz;
                fallback_match.lfh_offset = lfh_off;
            }
        }
        cd_cur += ZIP_CDH_FIXED_LEN + var_len;
    }

    const ZipCdEntry *sel = exact_match.found ? &exact_match
                          : (fallback_match.found ? &fallback_match : NULL);
    if (!sel) {
        zip_set_err(err_buf, err_cap, "Entry '%s' not found in ZIP archive.", target_name);
        return false;
    }

    if ((sel->gp_flags & 0x0001U) != 0U) {
        zip_set_err(err_buf, err_cap, "Encrypted ZIP entries are not supported.");
        return false;
    }
    if (sel->method != ZIP_METHOD_STORE && sel->method != ZIP_METHOD_DEFLATE) {
        zip_set_err(err_buf, err_cap, "Unsupported ZIP compression method %u.", (unsigned)sel->method);
        return false;
    }
    if (sel->uncomp_size > ZIP_MINI_MAX_OUT_LEN ||
        sel->comp_size == 0xFFFFFFFFU ||
        sel->uncomp_size == 0xFFFFFFFFU ||
        sel->lfh_offset == 0xFFFFFFFFU) {
        zip_set_err(err_buf, err_cap, "ZIP entry exceeds 32 MiB limit or uses ZIP64.");
        return false;
    }

    if ((size_t)sel->lfh_offset > eocd_off ||
        eocd_off - (size_t)sel->lfh_offset < ZIP_LFH_FIXED_LEN) {
        zip_set_err(err_buf, err_cap, "Invalid ZIP Local File Header offset.");
        return false;
    }
    const uint8_t *lfh = zip_buf + (size_t)sel->lfh_offset;
    if (read_le32(lfh) != ZIP_LFH_SIG) {
        zip_set_err(err_buf, err_cap, "Invalid ZIP Local File Header signature.");
        return false;
    }

    uint16_t lfh_method = read_le16(lfh + 8U);
    uint32_t lfh_crc = read_le32(lfh + 14U);
    uint32_t lfh_comp = read_le32(lfh + 18U);
    uint32_t lfh_uncomp = read_le32(lfh + 22U);
    uint16_t lfh_name_len = read_le16(lfh + 26U);
    uint16_t lfh_extra_len = read_le16(lfh + 28U);
    if (lfh_method != sel->method) {
        zip_set_err(err_buf, err_cap, "Mismatched ZIP Local File Header method.");
        return false;
    }
    if ((sel->gp_flags & 0x0008U) == 0U &&
        (lfh_crc != sel->crc32 || lfh_comp != sel->comp_size || lfh_uncomp != sel->uncomp_size)) {
        zip_set_err(err_buf, err_cap, "Mismatched ZIP Local File Header metadata.");
        return false;
    }

    size_t lfh_var_len = (size_t)lfh_name_len + (size_t)lfh_extra_len;
    size_t lfh_avail = eocd_off - (size_t)sel->lfh_offset - ZIP_LFH_FIXED_LEN;
    if (lfh_var_len > lfh_avail) {
        zip_set_err(err_buf, err_cap, "Truncated ZIP Local File Header.");
        return false;
    }
    size_t data_off = (size_t)sel->lfh_offset + ZIP_LFH_FIXED_LEN + lfh_var_len;
    if ((size_t)sel->comp_size > eocd_off - data_off) {
        zip_set_err(err_buf, err_cap, "Truncated ZIP entry payload.");
        return false;
    }

    uint8_t *plain = NULL;
    size_t plain_len = 0U;
    if (sel->method == ZIP_METHOD_STORE) {
        if (sel->comp_size != sel->uncomp_size) {
            zip_set_err(err_buf, err_cap, "Corrupted STORED ZIP entry sizes.");
            return false;
        }
        plain_len = (size_t)sel->uncomp_size;
        plain = sodium_malloc(plain_len + 1U);
        if (!plain) {
            zip_set_err(err_buf, err_cap, "Out of locked memory extracting ZIP entry.");
            return false;
        }
        if (plain_len > 0U) {
            memcpy(plain, zip_buf + data_off, plain_len);
        }
        plain[plain_len] = '\0';
    } else {
        if (!zip_inflate_raw(zip_buf + data_off,
                             (size_t)sel->comp_size,
                             (size_t)sel->uncomp_size,
                             &plain,
                             &plain_len,
                             err_buf,
                             err_cap)) {
            return false;
        }
        if (plain_len != (size_t)sel->uncomp_size) {
            lockfast_secret_free(plain);
            zip_set_err(err_buf, err_cap, "ZIP entry uncompressed size mismatch.");
            return false;
        }
    }

    uint32_t actual_crc = zip_crc32(plain, plain_len);
    if (actual_crc != sel->crc32) {
        lockfast_secret_free(plain);
        zip_set_err(err_buf,
                    err_cap,
                    "ZIP entry CRC-32 mismatch (expected 0x%08x, got 0x%08x).",
                    sel->crc32,
                    actual_crc);
        return false;
    }

    *out_buf = plain;
    *out_len = plain_len;
    return true;
}

/* ---------------- ZIP Writer ---------------- */

static void get_dos_datetime(uint16_t *out_time, uint16_t *out_date) {
    /* Fallback valid DOS timestamp: 2026-01-01 00:00:00 */
    uint16_t dos_time = 0U;
    uint16_t dos_date = (uint16_t)(((2026U - 1980U) << 9) | (1U << 5) | 1U);

    time_t now = time(NULL);
    if (now != (time_t)-1) {
        struct tm tm_buf;
#ifdef _WIN32
        if (gmtime_s(&tm_buf, &now) == 0) {
#else
        if (gmtime_r(&now, &tm_buf) != NULL) {
#endif
            int year = tm_buf.tm_year + 1900;
            if (year >= 1980 && year <= 2107) {
                dos_time = (uint16_t)(((unsigned int)tm_buf.tm_hour << 11) |
                                      ((unsigned int)tm_buf.tm_min << 5) |
                                      ((unsigned int)tm_buf.tm_sec >> 1));
                dos_date = (uint16_t)(((unsigned int)(year - 1980) << 9) |
                                      ((unsigned int)(tm_buf.tm_mon + 1) << 5) |
                                      (unsigned int)tm_buf.tm_mday);
            }
        }
    }

    *out_time = dos_time;
    *out_date = dos_date;
}

static bool write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
#ifdef _WIN32
        int chunk = (len - off > (size_t)INT_MAX) ? INT_MAX : (int)(len - off);
        int n = _write(fd, buf + off, (unsigned int)chunk);
#else
        ssize_t n = write(fd, buf + off, len - off);
#endif
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

bool zip_write_single_store_file(const char *out_path,
                                 const char *entry_name,
                                 const uint8_t *data,
                                 size_t data_len,
                                 char *err_buf,
                                 size_t err_cap) {
    if (!out_path || out_path[0] == '\0' || !entry_name || entry_name[0] == '\0' ||
        (!data && data_len > 0U)) {
        zip_set_err(err_buf, err_cap, "Invalid arguments for ZIP writer.");
        return false;
    }

    size_t name_len = strlen(entry_name);
    if (name_len > 4096U || data_len > (size_t)(UINT32_MAX - 16384U)) {
        zip_set_err(err_buf, err_cap, "ZIP entry name or payload exceeds 32-bit ZIP limits.");
        return false;
    }

    uint16_t dos_time = 0U;
    uint16_t dos_date = 0U;
    get_dos_datetime(&dos_time, &dos_date);
    uint32_t crc = zip_crc32(data, data_len);

    uint8_t lfh[ZIP_LFH_FIXED_LEN];
    memset(lfh, 0, sizeof(lfh));
    write_le32(lfh + 0U, ZIP_LFH_SIG);
    write_le16(lfh + 4U, 20U);
    write_le16(lfh + 6U, 0x0800U); /* UTF-8 filename flag */
    write_le16(lfh + 8U, ZIP_METHOD_STORE);
    write_le16(lfh + 10U, dos_time);
    write_le16(lfh + 12U, dos_date);
    write_le32(lfh + 14U, crc);
    write_le32(lfh + 18U, (uint32_t)data_len);
    write_le32(lfh + 22U, (uint32_t)data_len);
    write_le16(lfh + 26U, (uint16_t)name_len);
    write_le16(lfh + 28U, 0U);

    uint8_t cdh[ZIP_CDH_FIXED_LEN];
    memset(cdh, 0, sizeof(cdh));
    write_le32(cdh + 0U, ZIP_CDH_SIG);
    write_le16(cdh + 4U, 0x0314U); /* UNIX / PKZIP 2.0 */
    write_le16(cdh + 6U, 20U);
    write_le16(cdh + 8U, 0x0800U);
    write_le16(cdh + 10U, ZIP_METHOD_STORE);
    write_le16(cdh + 12U, dos_time);
    write_le16(cdh + 14U, dos_date);
    write_le32(cdh + 16U, crc);
    write_le32(cdh + 20U, (uint32_t)data_len);
    write_le32(cdh + 24U, (uint32_t)data_len);
    write_le16(cdh + 28U, (uint16_t)name_len);
    write_le16(cdh + 30U, 0U);
    write_le16(cdh + 32U, 0U);
    write_le16(cdh + 34U, 0U);
    write_le16(cdh + 36U, 0U);
    write_le32(cdh + 38U, 0100600U << 16);
    write_le32(cdh + 42U, 0U);

    uint32_t cd_size = (uint32_t)(ZIP_CDH_FIXED_LEN + name_len);
    uint32_t cd_offset = (uint32_t)(ZIP_LFH_FIXED_LEN + name_len + data_len);

    uint8_t eocd[ZIP_EOCD_FIXED_LEN];
    memset(eocd, 0, sizeof(eocd));
    write_le32(eocd + 0U, ZIP_EOCD_SIG);
    write_le16(eocd + 4U, 0U);
    write_le16(eocd + 6U, 0U);
    write_le16(eocd + 8U, 1U);
    write_le16(eocd + 10U, 1U);
    write_le32(eocd + 12U, cd_size);
    write_le32(eocd + 16U, cd_offset);
    write_le16(eocd + 20U, 0U);

#ifdef _WIN32
    int fd = _open(out_path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    int fd = open(out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
#endif
    if (fd < 0) {
        zip_set_err(err_buf, err_cap, "Refusing to open '%s': %s", out_path, strerror(errno));
        return false;
    }

    bool ok = write_all_fd(fd, lfh, sizeof(lfh)) &&
              write_all_fd(fd, (const uint8_t *)entry_name, name_len) &&
              write_all_fd(fd, data, data_len) &&
              write_all_fd(fd, cdh, sizeof(cdh)) &&
              write_all_fd(fd, (const uint8_t *)entry_name, name_len) &&
              write_all_fd(fd, eocd, sizeof(eocd));

#ifdef _WIN32
    if (_close(fd) != 0) {
        ok = false;
    }
#else
    if (!ok) {
        (void)close(fd);
    } else if (fsync(fd) != 0 || close(fd) != 0) {
        ok = false;
    }
#endif

    if (!ok) {
        zip_set_err(err_buf, err_cap, "Failed writing ZIP file '%s': %s", out_path, strerror(errno));
#ifdef _WIN32
        (void)remove(out_path);
#else
        (void)unlink(out_path);
#endif
        return false;
    }

    return true;
}
