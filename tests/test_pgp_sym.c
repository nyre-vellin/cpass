#define _POSIX_C_SOURCE 200809L

#include "bw_crypto.h"
#include "crypto.h"
#include "pgp_sym.h"
#include "runtime.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ASSERT_TRUE(cond)                                                          \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            abort();                                                               \
        }                                                                          \
    } while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t out_cap) {
    size_t slen = strlen(hex);
    ASSERT_TRUE((slen % 2U) == 0U);
    size_t n = slen / 2U;
    ASSERT_TRUE(n <= out_cap);
    for (size_t i = 0U; i < n; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        ASSERT_TRUE(hi >= 0 && lo >= 0);
        out[i] = (uint8_t)(((unsigned int)hi << 4) | (unsigned int)lo);
    }
    return n;
}

static void test_pgp_primitives_kats(void) {
    /* 1. NIST FIPS 180-4 SHA-1 */
    uint8_t sha1_empty_exp[20], sha1_abc_exp[20], sha1_got[20];
    ASSERT_TRUE(hex_to_bytes("da39a3ee5e6b4b0d3255bfef95601890afd80709", sha1_empty_exp, 20U) == 20U);
    ASSERT_TRUE(hex_to_bytes("a9993e364706816aba3e25717850c26c9cd0d89d", sha1_abc_exp, 20U) == 20U);

    pgp_sha1((const uint8_t *)"", 0U, sha1_got);
    ASSERT_TRUE(memcmp(sha1_got, sha1_empty_exp, 20U) == 0);
    pgp_sha1((const uint8_t *)"abc", 3U, sha1_got);
    ASSERT_TRUE(memcmp(sha1_got, sha1_abc_exp, 20U) == 0);

    /* 2. NIST SP 800-38A F.3.13 / F.3.14 AES-256-CFB128 */
    uint8_t key[32], iv[16], pt[64], exp_ct[64], got_ct[64], got_pt[64];
    ASSERT_TRUE(hex_to_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key, 32U) == 32U);
    ASSERT_TRUE(hex_to_bytes("000102030405060708090a0b0c0d0e0f", iv, 16U) == 16U);
    ASSERT_TRUE(hex_to_bytes("6bc1bee22e409f96e93d7e117393172a"
                             "ae2d8a571e03ac9c9eb76fac45af8e51"
                             "30c81c46a35ce411e5fbc1191a0a52ef"
                             "f69f2445df4f9b17ad2b417be66c3710", pt, 64U) == 64U);
    ASSERT_TRUE(hex_to_bytes("dc7e84bfda79164b7ecd8486985d3860"
                             "39ffed143b28b1c832113c6331e5407b"
                             "df10132415e54b92a13ed0a8267ae2f9"
                             "75a385741ab9cef82031623d55b1e471", exp_ct, 64U) == 64U);

    ASSERT_TRUE(bw_aes256_cfb_encrypt(key, iv, pt, 64U, got_ct));
    ASSERT_TRUE(memcmp(got_ct, exp_ct, 64U) == 0);
    ASSERT_TRUE(bw_aes256_cfb_decrypt(key, iv, got_ct, 64U, got_pt));
    ASSERT_TRUE(memcmp(got_pt, pt, 64U) == 0);

    /* Non-multiple-of-16 partial block + in-place encrypt/decrypt */
    uint8_t inplace[23];
    memcpy(inplace, pt, 23U);
    ASSERT_TRUE(bw_aes256_cfb_encrypt(key, iv, inplace, 23U, inplace));
    ASSERT_TRUE(memcmp(inplace, exp_ct, 23U) == 0);
    ASSERT_TRUE(bw_aes256_cfb_decrypt(key, iv, inplace, 23U, inplace));
    ASSERT_TRUE(memcmp(inplace, pt, 23U) == 0);
    ASSERT_TRUE(bw_aes256_cfb_encrypt(key, iv, NULL, 0U, NULL));

    /* 3. RFC 4880 CRC-24 and S2K count decoder + Iterated+Salted SHA-256 KAT */
    ASSERT_TRUE(pgp_crc24((const uint8_t *)"123456789", 9U) == 0x21CF02U);
    ASSERT_TRUE(pgp_s2k_decode_count(0U) == 1024U);
    ASSERT_TRUE(pgp_s2k_decode_count(96U) == 65536U);
    ASSERT_TRUE(pgp_s2k_decode_count(255U) == 65011712U);

    uint8_t salt[8], s2k_got[32], s2k_exp[32];
    ASSERT_TRUE(hex_to_bytes("0102030405060708", salt, 8U) == 8U);
    ASSERT_TRUE(hex_to_bytes("54c224cd652458d916a955b2983c7696a5e34808346ed235f7ad423285a49e7b", s2k_exp, 32U) == 32U);
    ASSERT_TRUE(pgp_s2k_iterated_sha256((const uint8_t *)"hunter2", 7U, salt, 65536U, s2k_got));
    ASSERT_TRUE(memcmp(s2k_got, s2k_exp, 32U) == 0);

    crypto_wipe(key, sizeof(key));
    crypto_wipe(s2k_got, sizeof(s2k_got));
    printf("PASS: test_pgp_primitives_kats\n");
}

static bool extract_armor_b64(const char *armored, uint8_t *out, size_t out_cap, size_t *out_len) {
    const char *blank = strstr(armored, "\n\n");
    if (!blank) {
        return false;
    }
    const char *p = blank + 2;
    const char *crc = strstr(p, "\n=");
    if (!crc) {
        return false;
    }
    char b64[262144];
    size_t blen = 0U;
    for (const char *cur = p; cur < crc; cur++) {
        if (*cur != '\r' && *cur != '\n') {
            if (blen + 1U >= sizeof(b64)) {
                return false;
            }
            b64[blen++] = *cur;
        }
    }
    b64[blen] = '\0';
    return bw_b64_decode(b64, blen, out, out_cap, out_len);
}

static void test_pgp_roundtrip_and_security(void) {
    char err[256];
    const char *pw = "CorrectHorseBatteryStaple!99";
    size_t pw_len = strlen(pw);

    /* 1. Empty (0B), small (17B), and large (128 KiB) payloads */
    const size_t sizes[3] = {0U, 17U, 131072U};
    uint8_t *large_pt = malloc(131072U);
    ASSERT_TRUE(large_pt != NULL);
    for (size_t i = 0U; i < 131072U; i++) {
        large_pt[i] = (uint8_t)((i * 131U + 17U) & 0xFFU);
    }

    for (size_t idx = 0U; idx < 3U; idx++) {
        size_t plen = sizes[idx];
        const uint8_t *pt = (idx == 0U) ? (const uint8_t *)""
                          : (idx == 1U) ? (const uint8_t *)"0123456789abcdef!"
                                        : large_pt;
        char *armored = NULL;
        size_t arm_len = 0U;
        uint8_t s2k_c = (idx == 1U) ? PGP_S2K_COUNT_PROTON : 96U;
        ASSERT_TRUE(pgp_sym_encrypt_armored(pt,
                                            plen,
                                            pw,
                                            pw_len,
                                            s2k_c,
                                            1767225600U,
                                            &armored,
                                            &arm_len,
                                            err,
                                            sizeof(err)));
        ASSERT_TRUE(armored != NULL && arm_len > 0U);

        uint8_t *dec = NULL;
        size_t dec_len = 0U;
        ASSERT_TRUE(pgp_sym_decrypt_locked((const uint8_t *)armored,
                                           arm_len,
                                           pw,
                                           pw_len,
                                           &dec,
                                           &dec_len,
                                           err,
                                           sizeof(err)));
        ASSERT_TRUE(dec_len == plen && dec[plen] == '\0');
        if (plen > 0U) {
            ASSERT_TRUE(memcmp(dec, pt, plen) == 0);
        }
        lockfast_secret_free(dec);

        /* Security rejections on small case */
        if (idx == 1U) {
            /* Wrong passphrase */
            ASSERT_TRUE(!pgp_sym_decrypt_locked((const uint8_t *)armored, arm_len, "wrong", 5U, &dec, &dec_len, err, sizeof(err)));
            ASSERT_TRUE(dec == NULL);

            /* S2K max limit exceeded (count=255 > 65536) */
            ASSERT_TRUE(!pgp_sym_decrypt_locked_ex((const uint8_t *)armored, arm_len, pw, pw_len, 65536U, &dec, &dec_len, err, sizeof(err)));

            /* Bad CRC-24 armor */
            char *crc_pos = strstr(armored, "\n=");
            ASSERT_TRUE(crc_pos != NULL);
            char orig_crc = crc_pos[2];
            crc_pos[2] = (orig_crc == 'A') ? 'B' : 'A';
            ASSERT_TRUE(!pgp_sym_decrypt_locked((const uint8_t *)armored, arm_len, pw, pw_len, &dec, &dec_len, err, sizeof(err)));
            crc_pos[2] = orig_crc;

            /* Raw binary OpenPGP + tampered ciphertext/MDC + partial-body SEIPD */
            uint8_t raw_bin[512];
            size_t raw_len = 0U;
            ASSERT_TRUE(extract_armor_b64(armored, raw_bin, sizeof(raw_bin), &raw_len));
            ASSERT_TRUE(pgp_sym_decrypt_locked(raw_bin, raw_len, pw, pw_len, &dec, &dec_len, err, sizeof(err)));
            ASSERT_TRUE(dec_len == plen && memcmp(dec, pt, plen) == 0);
            lockfast_secret_free(dec);

            /* Truncated packet */
            ASSERT_TRUE(!pgp_sym_decrypt_locked(raw_bin, raw_len - 5U, pw, pw_len, &dec, &dec_len, err, sizeof(err)));

            /* Flip bit in SEIPD ciphertext/MDC */
            raw_bin[raw_len - 3U] ^= 0x01U;
            ASSERT_TRUE(!pgp_sym_decrypt_locked(raw_bin, raw_len, pw, pw_len, &dec, &dec_len, err, sizeof(err)));
            raw_bin[raw_len - 3U] ^= 0x01U;

            /* Re-frame SEIPD v1 packet using partial-body length chunks (0xE5 = 32B) */
            /* raw_bin[0..47] = SKESK (48B); raw_bin[48] = 0xD2, raw_bin[49] = len (64B) */
            ASSERT_TRUE(raw_bin[48] == 0xD2U && raw_bin[49] < 192U);
            size_t seipd_body_len = raw_bin[49];
            ASSERT_TRUE(seipd_body_len > 32U);
            uint8_t partial_bin[512];
            size_t ppos = 0U;
            memcpy(partial_bin, raw_bin, 48U);
            ppos = 48U;
            partial_bin[ppos++] = 0xD2U;
            partial_bin[ppos++] = 0xE5U; /* 1 << 5 = 32 bytes partial chunk */
            memcpy(partial_bin + ppos, raw_bin + 50U, 32U);
            ppos += 32U;
            size_t rem_seipd = seipd_body_len - 32U;
            partial_bin[ppos++] = (uint8_t)rem_seipd;
            memcpy(partial_bin + ppos, raw_bin + 50U + 32U, rem_seipd);
            ppos += rem_seipd;
            ASSERT_TRUE(pgp_sym_decrypt_locked(partial_bin, ppos, pw, pw_len, &dec, &dec_len, err, sizeof(err)));
            ASSERT_TRUE(dec_len == plen && memcmp(dec, pt, plen) == 0);
            lockfast_secret_free(dec);
        }

        free(armored);
    }

    /* 2. Tag 8 Compressed Data Packet tests (algo 1 raw DEFLATE + algo 2 ZLIB + no-ESK SKESK) */
    static const char COMP_PT[] = "Compressed PGP Test Payload! AAAAAAAAAAAAAAAAAAAAAAAA";
    static const char TAG8_ALGO1_HEX[] =
        "013b6d9dc4901afc91c1393fb7a028b5b838354521c03d402124b5b8442120b132273f314551c111070000";
    static const char TAG8_ALGO2_HEX[] =
        "02789c3b6d9dc4901afc91c1393fb7a028b5b838354521c03d402124b5b8442120b132273f314551c1110700008bc41331";

    for (int mode = 0; mode < 2; mode++) {
        uint8_t comp_body[128];
        size_t comp_len = hex_to_bytes((mode == 0) ? TAG8_ALGO1_HEX : TAG8_ALGO2_HEX, comp_body, sizeof(comp_body));

        uint8_t salt[8] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
        uint8_t s2k_key[32];
        ASSERT_TRUE(pgp_s2k_iterated_sha256((const uint8_t *)"comp-pw", 7U, salt, 65536U, s2k_key));

        /* SKESK v4 with no ESK (13-byte body) */
        uint8_t pkt_buf[512];
        size_t pos = 0U;
        pkt_buf[pos++] = 0xC3U;
        pkt_buf[pos++] = 13U;
        pkt_buf[pos++] = 4U;
        pkt_buf[pos++] = 9U;
        pkt_buf[pos++] = 3U;
        pkt_buf[pos++] = 8U;
        memcpy(pkt_buf + pos, salt, 8U);
        pos += 8U;
        pkt_buf[pos++] = 96U;

        /* Inner Tag 8 packet (mode 0: new-format; mode 1: old-format indeterminate 0xA3) */
        size_t inner_pkt_len = ((mode == 0) ? 2U : 1U) + comp_len;
        size_t dec_len = 18U + inner_pkt_len + 22U;
        uint8_t dec_plain[512];
        randombytes_buf(dec_plain, 16U);
        dec_plain[16] = dec_plain[14];
        dec_plain[17] = dec_plain[15];
        size_t dpos = 18U;
        if (mode == 0) {
            dec_plain[dpos++] = 0xC8U; /* Tag 8 new-format */
            dec_plain[dpos++] = (uint8_t)comp_len;
        } else {
            dec_plain[dpos++] = 0xA3U; /* Tag 8 old-format indeterminate */
        }
        memcpy(dec_plain + dpos, comp_body, comp_len);
        dpos += comp_len;
        dec_plain[dpos++] = 0xD3U;
        dec_plain[dpos++] = 0x14U;
        pgp_sha1(dec_plain, dpos, dec_plain + dpos);

        uint8_t zero_iv[16] = {0};
        pkt_buf[pos++] = 0xD2U;
        pkt_buf[pos++] = (uint8_t)(1U + dec_len);
        pkt_buf[pos++] = 1U;
        ASSERT_TRUE(bw_aes256_cfb_encrypt(s2k_key, zero_iv, dec_plain, dec_len, pkt_buf + pos));
        pos += dec_len;

        uint8_t *dec = NULL;
        size_t dec_out_len = 0U;
        if (!pgp_sym_decrypt_locked(pkt_buf, pos, "comp-pw", 7U, &dec, &dec_out_len, err, sizeof(err))) {
            fprintf(stderr, "Tag8 mode %d failed: %s\n", mode, err);
            abort();
        }
        ASSERT_TRUE(dec_out_len == strlen(COMP_PT));
        ASSERT_TRUE(memcmp(dec, COMP_PT, dec_out_len) == 0);
        lockfast_secret_free(dec);
        crypto_wipe(s2k_key, sizeof(s2k_key));
        crypto_wipe(dec_plain, sizeof(dec_plain));
    }

    free(large_pt);
    printf("PASS: test_pgp_roundtrip_and_security\n");
}

static int run_cmd_argv(char *const argv[]) {
    pid_t pid = fork();
    ASSERT_TRUE(pid >= 0);
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void write_file_bytes(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    ASSERT_TRUE(f != NULL);
    ASSERT_TRUE(fwrite(buf, 1U, len, f) == len);
    ASSERT_TRUE(fclose(f) == 0);
}

static void cleanup_dir_recursive(const char *path) {
    DIR *d = opendir(path);
    if (!d) {
        return;
    }
    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[1024];
        int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n > 0 && (size_t)n < sizeof(child)) {
            struct stat st;
            if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
                cleanup_dir_recursive(child);
            } else {
                (void)unlink(child);
            }
        }
    }
    closedir(d);
    (void)rmdir(path);
}

static void test_gpg_bidirectional_interop(void) {
    if (access("/usr/bin/gpg", X_OK) != 0) {
        printf("SKIP: test_gpg_bidirectional_interop (/usr/bin/gpg not found)\n");
        return;
    }

    char gpghome_tmpl[] = "/tmp/lockfast_gpghome_XXXXXX";
    char *gpghome = mkdtemp(gpghome_tmpl);
    ASSERT_TRUE(gpghome != NULL);
    ASSERT_TRUE(chmod(gpghome, 0700) == 0);

    char lockfast_asc[512], gpg_dec_out[512], gpg_plain[512], gpg_asc[512];
    snprintf(lockfast_asc, sizeof(lockfast_asc), "%s/from_lockfast.asc", gpghome);
    snprintf(gpg_dec_out, sizeof(gpg_dec_out), "%s/gpg_dec.json", gpghome);
    snprintf(gpg_plain, sizeof(gpg_plain), "%s/plain.json", gpghome);
    snprintf(gpg_asc, sizeof(gpg_asc), "%s/from_gpg.asc", gpghome);

    const char *pass = "GpgInteropPass!2026";
    const char *sample_json =
        "{\"encrypted\":false,\"version\":\"1.45.0\",\"vaults\":{\"v1\":{\"items\":[{\"title\":\"interop\"}]}}}";
    size_t sample_len = strlen(sample_json);

    /* 1. Encrypt with pgp_sym_encrypt_armored(PGP_S2K_COUNT_PROTON) -> decrypt with gpg */
    char *armored = NULL;
    size_t arm_len = 0U;
    char err[256];
    ASSERT_TRUE(pgp_sym_encrypt_armored((const uint8_t *)sample_json,
                                        sample_len,
                                        pass,
                                        strlen(pass),
                                        PGP_S2K_COUNT_PROTON,
                                        1767225600U,
                                        &armored,
                                        &arm_len,
                                        err,
                                        sizeof(err)));
    write_file_bytes(lockfast_asc, (const uint8_t *)armored, arm_len);
    free(armored);

    char *const dec_argv[] = {
        "/usr/bin/gpg",
        "--homedir", gpghome,
        "--batch",
        "--yes",
        "--pinentry-mode", "loopback",
        "--passphrase", (char *)pass,
        "--output", gpg_dec_out,
        "--decrypt", lockfast_asc,
        NULL
    };
    ASSERT_TRUE(run_cmd_argv(dec_argv) == 0);

    FILE *f = fopen(gpg_dec_out, "rb");
    ASSERT_TRUE(f != NULL);
    char dec_buf[512];
    size_t nr = fread(dec_buf, 1U, sizeof(dec_buf), f);
    fclose(f);
    ASSERT_TRUE(nr == sample_len && memcmp(dec_buf, sample_json, sample_len) == 0);

    /* 2. Encrypt with gpg (both default compressed and --compress-algo none) -> decrypt with pgp_sym_decrypt_locked */
    write_file_bytes(gpg_plain, (const uint8_t *)sample_json, sample_len);

    for (int comp = 0; comp < 2; comp++) {
        (void)unlink(gpg_asc);
        char *const enc_argv_comp[] = {
            "/usr/bin/gpg",
            "--homedir", gpghome,
            "--batch", "--yes",
            "--symmetric", "--armor",
            "--cipher-algo", "AES256",
            "--s2k-digest-algo", "SHA256",
            "--s2k-mode", "3",
            "--s2k-count", "65536",
            "--pinentry-mode", "loopback",
            "--passphrase", (char *)pass,
            "--output", gpg_asc,
            gpg_plain,
            NULL
        };
        char *const enc_argv_none[] = {
            "/usr/bin/gpg",
            "--homedir", gpghome,
            "--batch", "--yes",
            "--symmetric", "--armor",
            "--cipher-algo", "AES256",
            "--s2k-digest-algo", "SHA256",
            "--s2k-mode", "3",
            "--s2k-count", "65536",
            "--compress-algo", "none",
            "--pinentry-mode", "loopback",
            "--passphrase", (char *)pass,
            "--output", gpg_asc,
            gpg_plain,
            NULL
        };
        ASSERT_TRUE(run_cmd_argv((comp == 0) ? enc_argv_comp : enc_argv_none) == 0);

        FILE *gf = fopen(gpg_asc, "rb");
        ASSERT_TRUE(gf != NULL);
        uint8_t asc_buf[4096];
        size_t alen = fread(asc_buf, 1U, sizeof(asc_buf), gf);
        fclose(gf);
        ASSERT_TRUE(alen > 0U && alen < sizeof(asc_buf));

        uint8_t *pt_out = NULL;
        size_t pt_out_len = 0U;
        ASSERT_TRUE(pgp_sym_decrypt_locked(asc_buf,
                                           alen,
                                           pass,
                                           strlen(pass),
                                           &pt_out,
                                           &pt_out_len,
                                           err,
                                           sizeof(err)));
        ASSERT_TRUE(pt_out_len == sample_len);
        ASSERT_TRUE(memcmp(pt_out, sample_json, sample_len) == 0);
        lockfast_secret_free(pt_out);
    }

    if (access("/usr/bin/gpgconf", X_OK) == 0) {
        char *const kill_argv[] = {"/usr/bin/gpgconf", "--homedir", gpghome, "--kill", "gpg-agent", NULL};
        (void)run_cmd_argv(kill_argv);
    }

    cleanup_dir_recursive(gpghome);

    printf("PASS: test_gpg_bidirectional_interop\n");
}

int main(void) {
    ASSERT_TRUE(crypto_init());
    test_pgp_primitives_kats();
    test_pgp_roundtrip_and_security();
    test_gpg_bidirectional_interop();
    printf("ALL PGP SYM TESTS PASSED\n");
    return 0;
}
