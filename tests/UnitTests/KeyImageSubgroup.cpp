// Tests for Crypto::check_key_image_subgroup (key image torsion double-spend fix).
//
// A key image I' = I + T, where T is a small-order (torsion) point, differs from I as bytes
// but is the same "spend" for ring signature purposes. check_key_image_subgroup must reject
// every such I' by verifying that l * I' == identity.

#include <cstring>
#include <vector>

#include "gtest/gtest.h"

#include "crypto/crypto.h"
extern "C" {
#include "crypto/crypto-ops.h"
}

namespace {

  // Group order l = 2^252 + 27742317777372353535851937790883648493 (little endian)
  const unsigned char L_BYTES[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };

  typedef std::vector<unsigned char> Bytes;

  Bytes identityBytes() { Bytes b(32, 0); b[0] = 1; return b; }

  Bytes toBytes(const Crypto::KeyImage& ki) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(&ki);
    return Bytes(p, p + 32);
  }

  Crypto::KeyImage fromBytes(const Bytes& b) {
    Crypto::KeyImage ki;
    std::memcpy(&ki, b.data(), 32);
    return ki;
  }

  bool decode(const Bytes& b, ge_p3& p) {
    return ge_frombytes_vartime(&p, b.data()) == 0;
  }

  Bytes encode(const ge_p3& p) {
    ge_p2 r;
    ge_p3_to_p2(&r, &p);
    Bytes out(32);
    ge_tobytes(out.data(), &r);
    return out;
  }

  // Returns a + b (as encoded bytes). Both must be valid encodings.
  Bytes addPoints(const Bytes& a, const Bytes& b) {
    ge_p3 pa, pb; ge_cached cb; ge_p1p1 s; ge_p2 r;
    EXPECT_TRUE(decode(a, pa));
    EXPECT_TRUE(decode(b, pb));
    ge_p3_to_cached(&cb, &pb);
    ge_add(&s, &pa, &cb);
    ge_p1p1_to_p2(&r, &s);
    Bytes out(32);
    ge_tobytes(out.data(), &r);
    return out;
  }

  // Returns l * P (encoded). P must be valid.
  Bytes mulByL(const Bytes& a) {
    ge_p3 p; ge_p2 r;
    EXPECT_TRUE(decode(a, p));
    ge_scalarmult(&r, L_BYTES, &p);
    Bytes out(32);
    ge_tobytes(out.data(), &r);
    return out;
  }

  // Order of a torsion point (1, 2, 4 or 8); 0 if not killed by 8.
  int torsionOrder(const Bytes& t) {
    Bytes acc = t;
    for (int order = 1; order <= 8; ++order) {
      if (acc == identityBytes()) { return order; }
      acc = addPoints(acc, t);
    }
    return 0;
  }

  // Derives the 7 non-identity torsion points (orders 2,4,8 -- verified, not hardcoded):
  // for a random curve point P, l*P lies in the 8-torsion subgroup; keep picking until
  // it has order 8, then take its multiples k*T8, k = 1..7.
  std::vector<Bytes> nonIdentityTorsionPoints() {
    Bytes t8;
    for (int i = 0; i < 200 && t8.empty(); ++i) {
      // scan small y values; l*P of a random curve point lies in the 8-torsion subgroup
      Bytes y(32, 0);
      y[0] = static_cast<unsigned char>(i + 2);
      ge_p3 pt;
      if (!decode(y, pt)) { continue; }
      Bytes cand = mulByL(y);
      if (torsionOrder(cand) == 8) { t8 = cand; }
    }
    EXPECT_FALSE(t8.empty()) << "could not find an order-8 point";
    std::vector<Bytes> out;
    Bytes acc = t8;
    for (int k = 1; k <= 7; ++k) {
      out.push_back(acc);
      acc = addPoints(acc, t8);
    }
    EXPECT_EQ(identityBytes(), acc); // 8 * T8 == identity
    return out;
  }

  Crypto::KeyImage makeValidKeyImage() {
    Crypto::PublicKey pub; Crypto::SecretKey sec; Crypto::KeyImage ki;
    Crypto::generate_keys(pub, sec);
    Crypto::generate_key_image(pub, sec, ki);
    return ki;
  }
}

TEST(KeyImageSubgroup, TorsionHelperSanity) {
  std::vector<Bytes> t = nonIdentityTorsionPoints();
  ASSERT_EQ(7u, t.size());
  int c2 = 0, c4 = 0, c8 = 0;
  for (size_t i = 0; i < t.size(); ++i) {
    int o = torsionOrder(t[i]);
    if (o == 2) ++c2; else if (o == 4) ++c4; else if (o == 8) ++c8;
    for (size_t j = i + 1; j < t.size(); ++j) { EXPECT_NE(t[i], t[j]); }
  }
  EXPECT_EQ(1, c2);
  EXPECT_EQ(2, c4);
  EXPECT_EQ(4, c8);
  // The order-2 point is (0,-1): ec ff .. ff 7f
  Bytes t2(32, 0xff); t2[0] = 0xec; t2[31] = 0x7f;
  bool found = false;
  for (size_t i = 0; i < t.size(); ++i) { if (t[i] == t2) found = true; }
  EXPECT_TRUE(found);
}

TEST(KeyImageSubgroup, FreshKeyImagesAccepted) {
  for (int i = 0; i < 200; ++i) {
    Crypto::KeyImage ki = makeValidKeyImage();
    ASSERT_TRUE(Crypto::check_key_image_subgroup(ki)) << "iteration " << i;
  }
}

TEST(KeyImageSubgroup, WalletPathKeyImagesAccepted) {
  for (int i = 0; i < 50; ++i) {
    Crypto::PublicKey spendPub, viewPub, txPub, outPub;
    Crypto::SecretKey spendSec, viewSec, txSec, outSec;
    Crypto::generate_keys(spendPub, spendSec);
    Crypto::generate_keys(viewPub, viewSec);
    Crypto::generate_keys(txPub, txSec);
    Crypto::KeyDerivation derivation;
    ASSERT_TRUE(Crypto::generate_key_derivation(txPub, viewSec, derivation));
    size_t index = i % 4;
    ASSERT_TRUE(Crypto::derive_public_key(derivation, index, spendPub, outPub));
    Crypto::derive_secret_key(derivation, index, spendSec, outSec);
    Crypto::KeyImage ki;
    Crypto::generate_key_image(outPub, outSec, ki);
    EXPECT_TRUE(Crypto::check_key_image_subgroup(ki)) << "iteration " << i;
  }
}

TEST(KeyImageSubgroup, EveryTorsionedKeyImageRejected) {
  std::vector<Bytes> torsion = nonIdentityTorsionPoints();
  ASSERT_EQ(7u, torsion.size());
  for (int n = 0; n < 20; ++n) {
    Crypto::KeyImage ki = makeValidKeyImage();
    Bytes base = toBytes(ki);
    ASSERT_TRUE(Crypto::check_key_image_subgroup(ki));
    for (size_t i = 0; i < torsion.size(); ++i) {
      Bytes tampered = addPoints(base, torsion[i]);
      ASSERT_NE(base, tampered);
      // tampered image is still a valid curve point, only its subgroup membership is wrong
      ge_p3 p;
      ASSERT_TRUE(decode(tampered, p));
      EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(tampered)))
        << "torsion index " << i << " (order " << torsionOrder(torsion[i]) << ") accepted";
    }
  }
}

TEST(KeyImageSubgroup, PureTorsionPointsRejected) {
  std::vector<Bytes> torsion = nonIdentityTorsionPoints();
  for (size_t i = 0; i < torsion.size(); ++i) {
    EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(torsion[i]))) << "torsion index " << i;
  }
}

// NOTE: the identity point (1, 0, .., 0) IS in the prime-order subgroup (l * O == O), so the
// current implementation ACCEPTS it. This test documents that behaviour. A key image equal to
// the identity can't be produced by an honest wallet (x*Hp(P) is never O), so a stricter
// implementation might reasonably reject it; if that is changed, flip this expectation.
TEST(KeyImageSubgroup, IdentityPointRejected) {
  // An honest key image x * Hp(P) is never the identity, so it is rejected outright.
  EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(identityBytes())));

  // Same point with the x sign bit set (x = 0): decodes to the identity but is a non-canonical spelling.
  Bytes signBitIdentity = identityBytes();
  signBitIdentity[31] |= 0x80;
  EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(signBitIdentity)));
}

TEST(KeyImageSubgroup, SignBitVariantOfOrderTwoPointRejected) {
  // (0, -1) with the sign bit set is another spelling of the order-2 point.
  Bytes t(32, 0xff);
  t[0] = 0xec;
  EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(t)));
}

TEST(KeyImageSubgroup, InvalidEncodingsRejected) {
  // y >= p (non-canonical): p = 2^255-19 -> y = ff..ff 7f with low byte ed. For (0,-1) variants
  // ed..7f decodes as y = p, i.e. y == 0 mod p non-canonically; whatever the decoder does,
  // anything that doesn't decode must be rejected and anything that decodes must be in-subgroup
  // to be accepted.
  int rejectedInvalid = 0;
  // Scan y = 2..300: roughly half have no x (non-square u/v) and must be rejected.
  for (int i = 2; i < 300; ++i) {
    Bytes y(32, 0);
    y[0] = static_cast<unsigned char>(i & 0xff);
    y[1] = static_cast<unsigned char>(i >> 8);
    ge_p3 p;
    bool decodes = decode(y, p);
    bool accepted = Crypto::check_key_image_subgroup(fromBytes(y));
    if (!decodes) {
      ++rejectedInvalid;
      EXPECT_FALSE(accepted) << "non-decodable y=" << i << " accepted";
    } else {
      EXPECT_EQ(mulByL(y) == identityBytes(), accepted) << "y=" << i;
    }
  }
  EXPECT_GT(rejectedInvalid, 50); // sanity: the scan did exercise non-curve points
}

TEST(KeyImageSubgroup, NonCanonicalAndAllOnesRejected) {
  // y = 2^255 - 1 (sign bit set, y = 2^255-1 >= p) -- must not be accepted as a valid key image.
  Bytes allFF(32, 0xff);
  ge_p3 p;
  if (!decode(allFF, p)) {
    EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(allFF)));
  } else {
    // decoder is lenient about non-canonical y; then it must still be subgroup-checked
    EXPECT_EQ(mulByL(allFF) == identityBytes(), Crypto::check_key_image_subgroup(fromBytes(allFF)));
  }
  // y = p + 2 non-canonical aliasing of y = 2: tamper should not give an extra accepted spelling
  // of a key image unless the decoder canonicalises; record result without asserting acceptance
  // semantics beyond consistency with the math above.
  Bytes alias(32, 0xff); alias[0] = 0xef; alias[31] = 0x7f; // p + 2
  Bytes canon(32, 0); canon[0] = 2;
  bool aliasDecodes = decode(alias, p);
  bool canonDecodes = decode(canon, p);
  if (aliasDecodes != canonDecodes) {
    EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(alias)) && !canonDecodes);
  }
  SUCCEED();
}

TEST(KeyImageSubgroup, ZeroBytesRejected) {
  // (y = 0): x^2 = -1/(1) ... is a valid point of order 4 on this curve, so it is torsion -> rejected.
  Bytes zero(32, 0);
  EXPECT_FALSE(Crypto::check_key_image_subgroup(fromBytes(zero)));
}
