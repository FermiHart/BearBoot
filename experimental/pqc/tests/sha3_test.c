/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/sha3.h>

#include <stdio.h>
#include <string.h>

#define MAX_DATA 1000u
#define MAX_DIGEST 64u

struct vector {
    size_t length;
    const char *sha3_256;
    const char *sha3_384;
    const char *sha3_512;
    const char *shake128_32;
    const char *shake256_64;
};

static const struct vector vectors[] = {
    {0,
     "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
     "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
     "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
     "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
     "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"},
    {1,
     "5d53469f20fef4f8eab52b88044ede69c77a6a68a60728609fc4a65ff531e7d0",
     "127677f8b66725bbcb7c3eae9698351ca41e0eb6d66c784bd28dcdb3b5fb12d0c8e840342db03ad1ae180b92e3504933",
     "7127aab211f82a18d06cf7578ff49d5089017944139aa60d8bee057811a15fb55a53887600a3eceba004de51105139f32506fe5b53e1913bfa6b32e716fe97da",
     "0b784469a0628e03861cd8a196dfafa0e9e8056d04cddcc49f0746b9ad43ccb2",
     "b8d01df855f7075882c636f6ddeacf41e5de0bbf30042ef0a86e36f4b8600d546c516501a6a3c821678d3d9943fa9e74b9b99fccd47aecc91dd1f4946b8355b3"},
    {135,
     "fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2",
     "25d2be1f5a681f8135992e0cc18a7b0758d1a880eb3c64d9c722f80d68b744bb3a89c223a0c38164cf4a423f91f8a533",
     "d942df0df09ac042cd3b641144c98d8fda0980bb037fc5c0e7f2e9a073b073dc4bb8a8c1f4cb5b45f5805c6523741ed0571d6779b15829b2faa280fc60b50645",
     "d11fafa27f42a8162b8ae013535771de81722c0abc8aa2bca01825462e2f8971",
     "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade07f4056bf081a1098101cea8132188c422136feb4687d1e2209f3fd28bedfb8f4"},
    {136,
     "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5",
     "ced899b993a69f66251a7872fbb87f8be5967857b2693e3feb032b3440dd94b78cab782debfa10956642ae536a8241e9",
     "ad8edff4f1b7aa1c63bbe49728ab9b165f7245b3d7102e6f99c261fc15d2d0bf6afef6a491720454a1349fbf5d848854875ac83a1156fd7f6e2a37af26c07fb2",
     "30bdfd69382cab028173fba7c6d53878ec18081358e52c955dc6f5d52b60b029",
     "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48d2154e46d59c0b9e8bc36ba035153691fbe83b9eff5dae4a"},
    {137,
     "ce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca",
     "ef446c45f31f98fe3aa92392ee4198d8c797128cb87da84ad008aad1e1d972d0c6d98ef74e99b4bc5b97ae92be53ee27",
     "3f827e5d7ddbd54ea1dba28cae0154eb5ff8d8d973770865861b7cdf5f091040889d55c0e74b672cead274fac1d4a559fd9185be898ab8969b5e78681527660d",
     "047a94427406b3ac81270fe1c3aafe1594f121bdca236dcb2c01cd977b41ee02",
     "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcbe42130c36f3540250ab11796980e773683f28d07f0f838606fb9c45e452bd38f"},
    {168,
     "369a33badfa618d58d16aaddeaff98d66b30a70c2deee42fc809b9721dc1c524",
     "a4f7bac5adf27c96bfcb084091d93c51b4e6e8442a7a1d473171c2d5a73f97ea8fbc4d619fcaa642d3b3aa97c9d7cbc6",
     "9567f47a24e5c3b934777516554d4875de4b1d8a59e18b6983827dd9bf394414eefdccf8f6b10acd3c08afa951be34a31d11065ccd486e71b530f33b7ef263e0",
     "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c",
     "1687771440dbcdaa8af7049dd319414a12a702caa4809a0ded089cb659219ea4b6385175ae6c8bb65d04a1a015d848a52d61b8c60e0a7c748ed963974ea70bb0"},
    {169,
     "6d9ef22b871f8518d91fe5fd48baf514f1165eca0a145f8975eb4b40898dab7c",
     "6858babfdd40fb2890e6efd2d32a06c5c9579c1ed70aca8796bd1b512e61233b0a3114cf78ef02cd9b2407c9d26447fa",
     "90334a76f71e06e0be572822109e7595f5ebcedbc668a863e50667aa79f372ec108f2ecf760e9439f2f212fa2bda28dbe4f1c69750d7ddcae9df2cd8aa813cd9",
     "015be3338c986d9846affa0f94b4afc2a76bc289c709e1a596ec9eccf090a773",
     "d639f47fb6b6836625c047a8240313bba11e3b7e479595b43b48ecd35cc89e9e4a44c78c1fc60e1f4b7c56c9568c78e8581207f66df0fe1bfbec31fab303818f"},
    {1000,
     "bd8b4d76041e0135e53fab1aaf425c7b1c129d8878ffb64cc31230ccafd7dc7c",
     "01269eed23d8f1c00d333933989211974c16fed038dfde30f8514168ae13e8409f565dbe4d81399b6ed23db9762f7989",
     "3d71681b54b99f11ddeb233b0a41b65896f7b30dda9e83d52864a4e818a09408e2f306028abe973298f96ee081a06e5ac8156cd7b856f0eb28270e1ca37bd0c6",
     "e666e4224e1a10753e9267e04c93764c4380baad17313529724720d9fca679af",
     "980bf59987a720e516297296f92a27bba960e48a40bd01a0415b2e5dee26313d0a3f3ce47abe9e0f73cf74dc4fe68a5d51259bda988fa50fe68735dcda7edc52"}
};

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int check_hex(const char *name, const uint8_t *got,
                     size_t size, const char *hex)
{
    uint8_t expected[MAX_DIGEST];
    size_t i;
    if (strlen(hex) != size * 2u) {
        fprintf(stderr, "%s: bad vector length\n", name);
        return 1;
    }
    for (i = 0; i < size; ++i) {
        int hi = hex_value(hex[i * 2u]);
        int lo = hex_value(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "%s: bad vector encoding\n", name);
            return 1;
        }
        expected[i] = (uint8_t)((hi << 4) | lo);
    }
    if (memcmp(got, expected, size) != 0) {
        fprintf(stderr, "%s: mismatch\n", name);
        return 1;
    }
    return 0;
}

static void fill_data(uint8_t *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) {
        data[i] = length <= 256u ? (uint8_t)i : (uint8_t)((i * 7u + 3u) & 0xffu);
    }
}

static int check_incremental(const uint8_t *data, size_t length)
{
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t one[256], many[256];
    size_t split = length / 3u;

    bbp_pqc_sha3_256(data, length, one);
    bbp_pqc_sha3_256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, data, split);
    bbp_pqc_sha3_update(&ctx, data + split, length - split);
    bbp_pqc_sha3_256_final(&ctx, many);
    if (memcmp(one, many, 32) != 0) return 1;

    bbp_pqc_shake256(data, length, one, 200);
    bbp_pqc_shake256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, data, split);
    bbp_pqc_sha3_update(&ctx, data + split, length - split);
    bbp_pqc_shake256_final(&ctx, many, 7);
    bbp_pqc_shake256_squeeze(&ctx, many + 7, 50);
    bbp_pqc_shake256_squeeze(&ctx, many + 57, 143);
    return memcmp(one, many, 200) != 0;
}

int main(void)
{
    uint8_t data[MAX_DATA];
    uint8_t out[MAX_DIGEST];
    size_t i;

    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        const struct vector *v = &vectors[i];
        fill_data(data, v->length);
        bbp_pqc_sha3_256(data, v->length, out);
        if (check_hex("sha3-256", out, 32, v->sha3_256)) return 1;
        bbp_pqc_sha3_384(data, v->length, out);
        if (check_hex("sha3-384", out, 48, v->sha3_384)) return 1;
        bbp_pqc_sha3_512(data, v->length, out);
        if (check_hex("sha3-512", out, 64, v->sha3_512)) return 1;
        bbp_pqc_shake128(data, v->length, out, 32);
        if (check_hex("shake128", out, 32, v->shake128_32)) return 1;
        bbp_pqc_shake256(data, v->length, out, 64);
        if (check_hex("shake256", out, 64, v->shake256_64)) return 1;
        if (check_incremental(data, v->length)) {
            fprintf(stderr, "incremental mismatch at length %lu\n",
                    (unsigned long)v->length);
            return 1;
        }
    }
    puts("pqc sha3/shake: OK (NIST vectors + incremental boundaries)");
    return 0;
}