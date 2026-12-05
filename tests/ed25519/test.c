/* RFC 8032 test vector 1 for the vendored TweetNaCl Ed25519. */
#include <stdio.h>
#include <string.h>
typedef unsigned char u8;
typedef unsigned long long u64;
void randombytes(u8 *p, u64 n) { while (n--) *p++ = 0; }
#include "tweetnacl.h"

static int hv(char c) { return c <= 57 ? c - 48 : (c | 32) - 87; }
static void fromhex(const char *s, u8 *o, int n) {
	int i;
	for (i = 0; i < n; i++) o[i] = (hv(s[2*i]) << 4) | hv(s[2*i+1]);
}

int main(void) {
	const char *seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
	const char *pkhex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
	const char *sighex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
	u8 sk[64], pk[32], expect[64], sm[128], m[128];
	u64 smlen = 0, mlen = 0;
	int ok, open;

	fromhex(seed, sk, 32);
	fromhex(pkhex, pk, 32);
	memcpy(sk + 32, pk, 32);
	fromhex(sighex, expect, 64);

	ok = crypto_sign(sm, &smlen, (const u8 *)"", 0, sk);
	open = crypto_sign_open(m, &mlen, sm, smlen, pk);
	printf("sign_ret=%d smlen=%llu sig_match=%d open_ret=%d mlen=%llu\n",
	       ok, smlen, memcmp(sm, expect, 64) == 0, open, mlen);
	return memcmp(sm, expect, 64) != 0 || open != 0 || mlen != 0;
}
