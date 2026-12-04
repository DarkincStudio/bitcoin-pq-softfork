/* Verify-time benchmark used to set PQ validation weights (PROTOTYPE, pq-softfork).
 * Compares liboqs verify (ML-DSA-44, SLH-DSA-SHA2-128s, Falcon-padded-512) with
 * libsecp256k1 BIP340 Schnorr verify. No crypto implemented here. */
#include <oqs/oqs.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

int main(void) {
    unsigned char msg[32]; memset(msg, 0x42, 32);
    int N = 2000;
    /* Schnorr */
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    unsigned char sk[32]; memset(sk, 7, 32);
    secp256k1_keypair kp; secp256k1_keypair_create(ctx, &kp, sk);
    secp256k1_xonly_pubkey xpk; secp256k1_keypair_xonly_pub(ctx, &xpk, NULL, &kp);
    unsigned char sig64[64]; secp256k1_schnorrsig_sign32(ctx, sig64, msg, &kp, NULL);
    double t0 = now(); int ok = 0;
    for (int i = 0; i < N * 5; i++) ok += secp256k1_schnorrsig_verify(ctx, sig64, msg, 32, &xpk);
    double schnorr = (now() - t0) / (N * 5) * 1e6;
    printf("%-22s pk %5d B  sig %5d B  verify %8.1f us  (x%.1f Schnorr)  ok=%d\n", "BIP340 Schnorr", 32, 64, schnorr, 1.0, ok == N * 5);
    const char *algs[] = {OQS_SIG_alg_ml_dsa_44, OQS_SIG_alg_slh_dsa_pure_sha2_128s, OQS_SIG_alg_falcon_padded_512};
    for (int a = 0; a < 3; a++) {
        OQS_SIG *s = OQS_SIG_new(algs[a]);
        unsigned char *pk = malloc(s->length_public_key), *k = malloc(s->length_secret_key), *sg = malloc(s->length_signature);
        size_t sl; OQS_SIG_keypair(s, pk, k);
        double ts = now(); int M = a == 1 ? 3 : 200;
        for (int i = 0; i < M; i++) OQS_SIG_sign(s, sg, &sl, msg, 32, k);
        double sign_us = (now() - ts) / M * 1e6;
        int n = a == 1 ? N / 4 : N; ok = 0; t0 = now();
        for (int i = 0; i < n; i++) ok += OQS_SIG_verify(s, msg, 32, sg, sl, pk) == OQS_SUCCESS;
        double us = (now() - t0) / n * 1e6;
        printf("%-22s pk %5zu B  sig %5zu B  verify %8.1f us  (x%.1f Schnorr)  sign %9.1f us  ok=%d\n", algs[a], s->length_public_key, sl, us, us / schnorr, sign_us, ok == n);
        OQS_SIG_free(s); free(pk); free(k); free(sg);
    }
    return 0;
}
