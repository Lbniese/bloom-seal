// libFuzzer target: detached signature envelope parsing and verification
// (bloom-seal/signature/v1). Inputs are capped at 1 MiB; the parser must never
// crash, over-read or allocate unbounded memory. Fixed test-only trusted keys
// let valid envelopes reach the OpenSSL verification and payload hashing paths.
#include "sig/sig.hpp"
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
using namespace bloom::seal;
using namespace bloom::seal::sig;

namespace {
// Public test-only fuzzing keys (RFC 8032 TEST 1 public key; throwaway ML-DSA-65 key).
constexpr std::string_view kEdPub = R"KEY(bloomseal-sig-ed2551916adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq67xffc)KEY";
constexpr std::string_view kMlDsa65Pub = R"KEY(bloomseal-sig-mldsa651w479l7nyc2y85cqce6mzgaj9dta7cgwyrztaga2pzlx8jwg3u5gll9ndwunc9qknve83u4jqqha0etkalmcuvrfd02mauqu4kfcjr8td4zveelzymqmhq8m4yg6dstg5scuktwfk3qctm4uwgu3wqtjs7fa9eye73v85myk9tvaa9yua8g960zm8pacuyt2t3r92t0z0rywutp5ehmlrz57f9a8yl200wwwr5khq334yan7ymrk7gvqterhkwzdu4kjfxzwatqrusumqfknkppadr6m490ywgsc9t62qehujzkwde77eeyfadsv5p0pasly0jstdk5rpzzx03upz5tvsrkd2suf65jwh9ftgxlzuat85fvzkw34lzpsqs4t443hd6u84lc5xd4g4j9m9tujewwv6zz26f87lvfhvucldesq95e4j8q5065xvycxqplzpttj34ay5le5p8q5m90z4g6v2ys7z3xxqlk88mgxv7sv0ge4mj226s28ftjsd3z9kmx5tgefsacxe9acx9va749p9sc4655r77xugjasmp82x8h3krx8d8q97h08gaszy9jeaag3e7jv2zlcdqqhj4e0hvgp5egwhxty0e7cm7e6nhpmr6n3dgfuvkydkw2h9yfx4h6mfwd0l7m66gl64k5l7ekxgp0x4uaxk3p3rlvhrfcvlr4yla7vxvy8nrj4f4vmelkzpk0eynja7r56k26qjw750ejr8tsv3u3kstx689afdy7q09tkx8uvumcv8s57tc8k5mwa6mwcfg6vqfp7tup5p97zzu9pn7yhj8p9gn40ms9ap94uxrhvwpps4zjnp5ms4f54gv0xp0t2qahzl93j2y9uknzsh8v8yth7z4y6tdqmfy860jc03ems7gprzcf3d0wf4824lyq3eum4uqsqes4x9pr3e0f4tf9c60txsdnvz7md25nnd3x6ks3zstgrdlj8s7e5238m9v2zamakn8m4cwnjhmlgkcfxq34l3g7pwgp3u3z464z4623spn3vhm9alre4vmwlx4ms7qlr7wlftwmr5czhq5s79u5yp62yrmlcssu33gqh9qp0ypqnnluftt4z7tmwl7vcgkwytzz5r6jxm2puvwk2yg4e8kvtswztaf6kq87jw2fuawk6m0w4ad4cx0uhhsalxygvzkljhehr3w3ygyp0gr2q9n537z2pnmvnhj4uzmmte00jaky7vr76t33a0dhwelltjccq6vh5kwjqylgn3gu09s94fk47pu0wulq0n797ezxv2al8sxvtldpck4fz2uuu66dfwqrynpld5n9drcrv9lmtq36fevtqdmlwcl9nlg2dcudwnzvajmtcyvwxr7acxn359afwv3nkcsse8muy3k5fcv4a3e4zjz85epxgvsv2ezqdcrhqf2czd5vmt80j3kf8jhfjjce6e2n7897c7fcrzl2j2s2hhxlsxpxcxhe8p8886p3fhlpp0pu0lwthcpfm8mahvvtwglgtdchsngtnm98mrqj9fxulnwz7mysc47lg8e9x68qxgcxyxdcymc2cndv4747j55ddy635atpp5hanmujjj3a4glx3p5kvfzt9cmdp33v8n25j35pf76txgv4m7gfzkma63qlyu79kfchgnqmnxl2j2ufncpw4rux8e7t3dr2c8jjpu8yxnfy0w79h0z36anvkyxmnytdgyf5deurn3pkf0z4djl0ww8yzjpelhqeyrydf03zkncz9a7h8sa9aqyxmdxd2fgr9myentn3ghwgrt4f4w8ujusun0gxu33lvqr68hevnsjrct9l7re8wu76zd97rz9pk48wsz6c9a6da42z7qvsvpj0r768l8qzdzvapsmapqajafasm4fqn2z8mlvhdrw64zg8xzrxku7ft586x56tkjws8h4aazdc63uw3wyk6wtg7sa0r3629h0t65cmzrzcq0tpyhkschxqw9t46748nu7r4w6szrdydd7kfx3286fszekmeg3286d9nel5hlpe5n9x2qd9xm54wg3kx89mwkn2jr2nkcky9g43c248v68duktacj0uscsapj45xaur2rrktmmkvd07wfvl6ns5c8jws8ra5u9ehgccgl9f46cwch8jg5qewpsfe5gk5ga0rdvts6wzeuwqgkuf9pazwa6kmrpe977deu8ffm8sfvec3wwvqt4ut4sfmef79a7pcmr6apqhen96sn4dmzzxmylg5muyljythtgmsyvy6eekk2cedmskk536j6lwpyzg74ec3qwtewtx0wy9p5gv46tcg4j2p5mpdyp207708whhqfe5qwdvzejcjkr0rpjt58zl6mqhcryvz88jgnannjwac63z3rdua4rcxpkqnraxlaxrd4u79r5hkw2zjxtqgeyx7rdwxquzjxf8cvzsxxlkpxppj48n4eurca094sgs8rdtrfc8d2s9m44zj7wtce2h5r40m62gvj6urqwwghmwc8jye3rhpa9guk8lp9a4yllkvnv5pfs6rjk22x2lsdmzse36h4d2swas8gfm722hc87ufyut2ufxy7xl54jre6a2tqjl6xn55xnd63cr33cm4w2e6jd0698qsg2qtaudh49pfrrss0vn3fax5cmd5l50wnsm24lphqvv40jtwu4jhj7wzaqh5xtz9hw45pl9y3f09avrxtuvs9aypwl4mqle8ul5madfhmya8xuc8h0zxjru0p9jgs3lskgwk65m8tv533hw5prfx0zx0fwyj3nzyuswqjz7a6g43h6fc7e36vv78zgrrjpeqh3gpjwxjra8vpx030ws9xll5cdlqf0nfjpplgx9tv99l44yzeaq8zvgxfcwlw8n73zv057actutk40v2vxmv3qgh4tdkxpcxa2lthy9mz6z5qd44fe302kxurr5e9xpna564pemdtt6dsrvv5lwkvjzsk5er66xpnfj5xpwv5d5x67gj03pzrykk8hf5vyxquj594sjj5253my2zpnuqeyqjqma9nlxru8asre5tzy7f4axt69n4p6d68h0s6kz80vgguu0zraltpw3qvay7pptmmvddgae2jy4ryv3q4jdzqv30clt)KEY";
constexpr std::string_view kEdIdentity = R"KEY(BLOOMSEAL-SIG-ED25519-SK1N4SMR800L4DXPW5YFT6F9MPVC3ZYN3TF0VEXJXTS8WKQX89W0ASQSQLYXQ)KEY";
constexpr std::string_view kMlDsa65Identity = R"KEY(BLOOMSEAL-SIG-MLDSA65-SK1JN9PY2VDMP42763D730VCMU026R2YUNZZY7Z2H3J5XULEVV8SLLQP7AV6X)KEY";
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    const std::string input(reinterpret_cast<const char*>(data), size);
    // 1. Verify arbitrary bytes as a detached signature envelope against
    //    explicit trusted keys (parsing, trust matching, verification, hashing).
    const std::string trusted_keys[] = {std::string(kEdPub), std::string(kMlDsa65Pub)};
    for (const std::string& key : trusted_keys) {
        try {
            std::istringstream sig(input);
            std::istringstream payload("fuzz-payload-bytes");
            (void)verify_detached(payload, sig, std::span<const std::string>(&key, 1));
        } catch (const std::exception&) {
        }
    }
    // 2. Parse only.
    try {
        std::istringstream sig(input);
        (void)parse_detached_signature(sig);
    } catch (const std::exception&) {
    }
    // 3. Textual key decoding (bounded to the maximum key text length).
    if (size <= max_key_text_length) {
        try {
            (void)decode_key(input);
        } catch (const std::exception&) {
        }
    }
    // 4. Trust-store text parsing (P9-12): one public key per line, comments,
    //    blank lines, CRLF, duplicates, invalid lines and invalid/small-order
    //    Ed25519 keys. Bounded to 64 KiB so each input stays cheap.
    if (size <= 65536) {
        try {
            (void)parse_trust_store_text(std::string_view(reinterpret_cast<const char*>(data), size));
        } catch (const std::exception&) {
        }
    }
    // 5. Fixed valid signing identities (when supplied verbatim) exercise key
    //    import, signing and a verification round trip.
    for (const std::string_view id : {kEdIdentity, kMlDsa65Identity}) {
        if (input == id) {
            try {
                const std::string identity(id);
                const std::string pub = derive_signing_public_key(identity);
                std::istringstream payload("fuzz-sign");
                std::ostringstream out;
                sign_detached(payload, out, identity);
                std::istringstream sig(out.str());
                std::istringstream verify_payload("fuzz-sign");
                (void)verify_detached(verify_payload, sig, std::span<const std::string>(&pub, 1));
            } catch (const std::exception&) {
            }
        }
    }
    return 0;
}
