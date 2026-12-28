/* gen-cert.c - the bench client identity: RSA-2048 key + self-signed X.509 (CN "MoonlightOverdrive",
 * 10 years), built with the prebuilt mbedTLS (build/mbedtls/library).
 *
 * WHY PEM, not DER: this vendored moonlight-common-c (Pairing.c / PlatformCrypto.h) consumes the
 * client identity as PEM strings through PAIRING_CONFIG{clientCertPem,clientKeyPem} - the older
 * CC_KEY_PAIR/DER connection-parameter path no longer exists. The cert mirrors exactly what
 * common-c's own LiGenerateClientKeyPair produces (PlatformCrypto.c:1413): basicConstraints
 * CA:FALSE, keyUsage digitalSignature, extKeyUsage clientAuth, SKI hash - because Sunshine runs
 * the client cert through OpenSSL X509_verify_cert() as a trust anchor, and Moonlight's field set
 * is what that path accepts today.
 *
 * Linked into bench-player (bench_ensure_cert() generates the files once, next to the exe).
 * Standalone: compile -DGEN_CERT_MAIN for a "gen-cert.exe" that (re)creates them.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mbedtls/build_info.h"
#include "mbedtls/platform.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/pk.h"
#include "mbedtls/rsa.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"      /* mbedtls 3.x: the x509write_crt_* API lives here too */
#include "mbedtls/pem.h"
#include "mbedtls/oid.h"

#define GEN_CN            "MoonlightOverdrive"
#define GEN_RSA_BITS      2048
#define GEN_VALIDITY_DAYS 3650            /* 10 years */
#define GEN_BACKDATE_DAYS 2               /* tolerate host RTC/timezone skew (Moonlight does this) */

static int write_text_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fputs(text, f);
    fclose(f);
    return 0;
}

char *bench_read_file(const char *path)             /* malloc'd NUL-terminated, NULL on failure */
{
    FILE *f = fopen(path, "rb");
    long n;
    char *buf;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > (1 << 20)) { fclose(f); return NULL; }
    buf = (char *)malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    buf[n] = 0;
    fclose(f);
    return buf;
}

#define CHECK0(call)                                                      \
    do {                                                                  \
        int _rc = (call);                                                 \
        if (_rc != 0) {                                                   \
            fprintf(stderr, "[cert] FAILED %s -> -0x%04x\n", #call, -_rc); \
            goto done;                                                    \
        }                                                                 \
    } while (0)

static void fmt_utc(char *out, size_t cap, time_t t)
{
    struct tm tmv;
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    strftime(out, cap, "%Y%m%d%H%M%S", &tmv);   /* GeneralizedTime: 15 digit chars */
}

int bench_gen_cert_pem(char **certPem, char **keyPem)
{
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context pk;
    mbedtls_x509write_cert crt;
    mbedtls_mpi serial;
    unsigned char der[4096];
    unsigned char keybuf[4096];
    unsigned char pem[8192];
    char notBefore[32], notAfter[32];
    mbedtls_asn1_sequence eku;
    const char *pers = "moonlight-overdrive-bench";
    time_t now = time(NULL);
    int ret = -1;
    int n;
    size_t pemLen = 0;

    *certPem = NULL;
    *keyPem = NULL;

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&pk);
    mbedtls_x509write_crt_init(&crt);
    mbedtls_mpi_init(&serial);

    CHECK0(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                              (const unsigned char *)pers, strlen(pers)));
    CHECK0(mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)));
    CHECK0(mbedtls_rsa_gen_key(mbedtls_pk_rsa(pk), mbedtls_ctr_drbg_random, &drbg,
                            GEN_RSA_BITS, 65537));

    /* random, RFC 5280-positive serial */
    {
        unsigned char serialRaw[16];
        CHECK0(mbedtls_ctr_drbg_random(&drbg, serialRaw, sizeof serialRaw));
        serialRaw[0] = (unsigned char)((serialRaw[0] & 0x7F) | 0x01);
        CHECK0(mbedtls_mpi_read_binary(&serial, serialRaw, sizeof serialRaw));
    }

    fmt_utc(notBefore, sizeof notBefore, now - GEN_BACKDATE_DAYS * 86400);
    fmt_utc(notAfter, sizeof notAfter, now + (GEN_VALIDITY_DAYS + GEN_BACKDATE_DAYS) * 86400);

    mbedtls_x509write_crt_set_subject_key(&crt, &pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &pk);
    CHECK0(mbedtls_x509write_crt_set_subject_name(&crt, "CN=" GEN_CN));
    CHECK0(mbedtls_x509write_crt_set_issuer_name(&crt, "CN=" GEN_CN));
    CHECK0(mbedtls_x509write_crt_set_serial(&crt, &serial));
    CHECK0(mbedtls_x509write_crt_set_validity(&crt, notBefore, notAfter));
    CHECK0(mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1));   /* CA:FALSE */
    CHECK0(mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE));
    memset(&eku, 0, sizeof eku);
    eku.next = NULL;
    eku.buf.tag = MBEDTLS_ASN1_OID;                                    /* cert_write.c:43 idiom */
    eku.buf.len = MBEDTLS_OID_SIZE(MBEDTLS_OID_CLIENT_AUTH);
    eku.buf.p = (unsigned char *) MBEDTLS_OID_CLIENT_AUTH;
    CHECK0(mbedtls_x509write_crt_set_ext_key_usage(&crt, &eku));
    CHECK0(mbedtls_x509write_crt_set_subject_key_identifier(&crt));
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);

    n = mbedtls_x509write_crt_der(&crt, der, sizeof der, mbedtls_ctr_drbg_random, &drbg);
    if (n <= 0) goto done;
    /* write_crt_der writes right-aligned: skip the unused head.
     * NB: mbedtls_pem_write_buffer appends the base64 DIRECTLY after the label string, so the
     * label must carry its trailing \n. Without it the base64 shares the BEGIN line: OpenSSL and
     * Sunshine still parse that (getservercert accepted our clientcert), but mbedTLS's own
     * parser refuses the file (-0x2780) - which killed every place the bench reads its own
     * identity back (serverchallengeresp pem_to_der + all mTLS legs). */
    CHECK0(mbedtls_pem_write_buffer("-----BEGIN CERTIFICATE-----\n", "-----END CERTIFICATE-----\n",
                                 der + sizeof der - (size_t)n, (size_t)n,
                                 pem, sizeof pem, &pemLen));
    *certPem = strdup((const char *)pem);

    CHECK0(mbedtls_pk_write_key_pem(&pk, keybuf, sizeof keybuf));
    *keyPem = strdup((const char *)keybuf);
    ret = (*certPem && *keyPem) ? 0 : -1;

done:
    if (ret != 0) {
        free(*certPem); *certPem = NULL;
        free(*keyPem); *keyPem = NULL;
    }
    mbedtls_mpi_free(&serial);
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return ret;
}

int bench_ensure_cert(const char *certPath, const char *keyPath)
{
    char *cert, *key;
    if (bench_read_file(certPath) && bench_read_file(keyPath)) {
        printf("[cert] using existing identity: %s / %s\n", certPath, keyPath);
        return 0;
    }
    printf("[cert] generating RSA-2048 self-signed identity (CN=%s, %d years)...\n",
           GEN_CN, GEN_VALIDITY_DAYS / 365);
    if (bench_gen_cert_pem(&cert, &key) != 0) {
        fprintf(stderr, "[cert] FAILED to generate the keypair\n");
        return -1;
    }
    if (write_text_file(certPath, cert) != 0 || write_text_file(keyPath, key) != 0) {
        fprintf(stderr, "[cert] FAILED to write %s / %s\n", certPath, keyPath);
        free(cert); free(key);
        return -1;
    }
    free(cert); free(key);
    printf("[cert] written: %s / %s\n", certPath, keyPath);
    return 0;
}

#ifdef GEN_CERT_MAIN
int main(int argc, char **argv)
{
    const char *c = argc > 1 ? argv[1] : "bench-cert.pem";
    const char *k = argc > 2 ? argv[2] : "bench-key.pem";
    (void)remove(c);                              /* regenerate on demand */
    (void)remove(k);
    return bench_ensure_cert(c, k) == 0 ? 0 : 1;
}
#endif
