// pq-softfork: microbenchmark of single-threaded signature verification.
// Compares liboqs (pinned 0.16.0, portable or dispatch build) PQ verify against
// libsecp256k1 BIP340 Schnorr verify on the same machine. PROTOTYPE.
// Build: see scripts/bench.sh
#include <oqs/oqs.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

static double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

int main(int argc, char** argv)
{
    const int iters_scale = argc > 1 ? atoi(argv[1]) : 1;
    OQS_init();
    unsigned char msg[32];
    for (int i = 0; i < 32; ++i) msg[i] = i * 7 + 1;
    // Schnorr
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    unsigned char seckey[32];
    for (int i = 0; i < 32; ++i) seckey[i] = i + 1;
    secp256k1_keypair kp;
    secp256k1_keypair_create(ctx, &kp, seckey);
    secp256k1_xonly_pubkey xpk;
    secp256k1_keypair_xonly_pub(ctx, &xpk, nullptr, &kp);
    unsigned char ssig[64];
    secp256k1_schnorrsig_sign32(ctx, ssig, msg, &kp, nullptr);
    int n = 20000 * iters_scale, ok = 0;
    double t0 = now();
    for (int i = 0; i < n; ++i) ok += secp256k1_schnorrsig_verify(ctx, ssig, msg, 32, &xpk);
    const double schnorr_us = (now() - t0) / n * 1e6;
    printf("schnorr_us %.2f (ok=%d)\n", schnorr_us, ok == n);
    printf("liboqs %s\n", OQS_version());
    const char* algs[] = {OQS_SIG_alg_ml_dsa_44, OQS_SIG_alg_slh_dsa_pure_sha2_128s, OQS_SIG_alg_falcon_padded_512};
    const int iters[] = {5000, 300, 10000};
    for (int a = 0; a < 3; ++a) {
        OQS_SIG* s = OQS_SIG_new(algs[a]);
        std::vector<unsigned char> pk(s->length_public_key), sk(s->length_secret_key), sig(s->length_signature);
        size_t len;
        OQS_SIG_keypair(s, pk.data(), sk.data());
        OQS_SIG_sign(s, sig.data(), &len, msg, 32, sk.data());
        int m = iters[a] * iters_scale, good = 0;
        double t = now();
        for (int i = 0; i < m; ++i) good += OQS_SIG_verify(s, msg, 32, sig.data(), len, pk.data()) == OQS_SUCCESS;
        const double us = (now() - t) / m * 1e6;
        printf("%s verify_us %.2f ratio_vs_schnorr %.2f fair_weight %.0f (ok=%d)\n", algs[a], us, us / schnorr_us, 50.0 * us / schnorr_us, good == m);
        OQS_SIG_free(s);
    }
}
