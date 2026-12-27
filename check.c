/* Build check for liboqs: ML-KEM-768 keypair, encaps, decaps. */
#include <stdio.h>
#include <string.h>
#include <oqs/oqs.h>

int main(void) {
    OQS_init();
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) { fprintf(stderr, "ML-KEM-768 is not available in this build\n"); return 1; }
    uint8_t *pk = OQS_MEM_malloc(kem->length_public_key);
    uint8_t *sk = OQS_MEM_malloc(kem->length_secret_key);
    uint8_t *ct = OQS_MEM_malloc(kem->length_ciphertext);
    uint8_t *ss1 = OQS_MEM_malloc(kem->length_shared_secret);
    uint8_t *ss2 = OQS_MEM_malloc(kem->length_shared_secret);
    if (!pk || !sk || !ct || !ss1 || !ss2) return 1;
    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS ||
        OQS_KEM_encaps(kem, ct, ss1, pk) != OQS_SUCCESS ||
        OQS_KEM_decaps(kem, ss2, ct, sk) != OQS_SUCCESS) {
        fprintf(stderr, "KEM error\n"); return 1;
    }
    int ok = memcmp(ss1, ss2, kem->length_shared_secret) == 0;
    printf("liboqs %s, %s: ek %zu B, dk %zu B, ct %zu B, shared secrets %s\n",
           OQS_version(), kem->method_name, kem->length_public_key,
           kem->length_secret_key, kem->length_ciphertext, ok ? "match" : "DO NOT match");
    OQS_MEM_secure_free(sk, kem->length_secret_key);
    OQS_MEM_secure_free(ss1, kem->length_shared_secret);
    OQS_MEM_secure_free(ss2, kem->length_shared_secret);
    OQS_MEM_insecure_free(pk); OQS_MEM_insecure_free(ct);
    OQS_KEM_free(kem); OQS_destroy();
    return ok ? 0 : 1;
}
