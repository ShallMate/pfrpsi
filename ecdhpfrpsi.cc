// Copyright 2024 Guowei LING.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "ecdhpfrpsi.h"

#include <coproto/Common/macoro.h>
#include <cryptoTools/Crypto/AES.h>
#include <immintrin.h>
#include <omp.h>
#include <sparsehash/dense_hash_map>
#include <volePSI/Paxos.h>
#include <libdivide.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <future>
#include <memory>
#include <mutex>
#include <random>
#include <stdexcept>
#include <thread>

namespace pfrpsi {

namespace {

// ============================================================================
// Constant-time Curve25519 (X25519, RFC 7748) in 5-limb radix-2^51 arithmetic
// ============================================================================
using u128 = unsigned __int128;
static constexpr uint64_t kMask51 = (1ULL << 51) - 1;

struct Fe {
  uint64_t v[5];
};

inline Fe FeZero() { return {{0, 0, 0, 0, 0}}; }
inline Fe FeOne() { return {{1, 0, 0, 0, 0}}; }

inline Fe FeAdd(const Fe& a, const Fe& b) {
  return {{a.v[0] + b.v[0], a.v[1] + b.v[1], a.v[2] + b.v[2], a.v[3] + b.v[3],
           a.v[4] + b.v[4]}};
}

// Subtract with 2*p bias to keep limbs non-negative
inline Fe FeSub(const Fe& a, const Fe& b) {
  static constexpr uint64_t b0 = 0xFFFFFFFFFFFDAULL;  // 2 * (2^51 - 19)
  static constexpr uint64_t b1 = 0xFFFFFFFFFFFFEULL;  // 2 * (2^51 - 1)
  return {{a.v[0] + b0 - b.v[0], a.v[1] + b1 - b.v[1], a.v[2] + b1 - b.v[2],
           a.v[3] + b1 - b.v[3], a.v[4] + b1 - b.v[4]}};
}

inline Fe FeMul(const Fe& a, const Fe& b) {
  const uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3],
                 a4 = a.v[4];
  const uint64_t b0 = b.v[0], b1 = b.v[1], b2 = b.v[2], b3 = b.v[3],
                 b4 = b.v[4];
  const uint64_t b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19,
                 b4_19 = b4 * 19;

  u128 c0 = u128(a0) * b0 + u128(a1) * b4_19 + u128(a2) * b3_19 +
            u128(a3) * b2_19 + u128(a4) * b1_19;
  u128 c1 = u128(a0) * b1 + u128(a1) * b0 + u128(a2) * b4_19 +
            u128(a3) * b3_19 + u128(a4) * b2_19;
  u128 c2 = u128(a0) * b2 + u128(a1) * b1 + u128(a2) * b0 + u128(a3) * b4_19 +
            u128(a4) * b3_19;
  u128 c3 = u128(a0) * b3 + u128(a1) * b2 + u128(a2) * b1 + u128(a3) * b0 +
            u128(a4) * b4_19;
  u128 c4 = u128(a0) * b4 + u128(a1) * b3 + u128(a2) * b2 + u128(a3) * b1 +
            u128(a4) * b0;

  uint64_t r0, r1, r2, r3, r4;
  c1 += c0 >> 51;
  r0 = static_cast<uint64_t>(c0) & kMask51;
  c2 += c1 >> 51;
  r1 = static_cast<uint64_t>(c1) & kMask51;
  c3 += c2 >> 51;
  r2 = static_cast<uint64_t>(c2) & kMask51;
  c4 += c3 >> 51;
  r3 = static_cast<uint64_t>(c3) & kMask51;
  r0 += static_cast<uint64_t>(c4 >> 51) * 19;
  r4 = static_cast<uint64_t>(c4) & kMask51;

  r1 += r0 >> 51;
  r0 &= kMask51;
  return {{r0, r1, r2, r3, r4}};
}

inline Fe FeSq(const Fe& a) {
  const uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3],
                 a4 = a.v[4];
  const uint64_t a0_2 = a0 * 2, a1_2 = a1 * 2, a2_2 = a2 * 2, a3_2 = a3 * 2;
  const uint64_t a1_38 = a1 * 38, a2_38 = a2 * 38, a3_38 = a3 * 38,
                 a4_19 = a4 * 19, a4_38 = a4 * 38;

  u128 c0 = u128(a0) * a0 + u128(a1_38) * a4 + u128(a2_38) * a3;
  u128 c1 = u128(a0_2) * a1 + u128(a2_38) * a4 + u128(a3) * (a3 * 19);
  u128 c2 = u128(a0_2) * a2 + u128(a1) * a1 + u128(a3_38) * a4;
  u128 c3 = u128(a0_2) * a3 + u128(a1_2) * a2 + u128(a4) * a4_19;
  u128 c4 = u128(a0_2) * a4 + u128(a1_2) * a3 + u128(a2) * a2;
  (void)a2_2;
  (void)a3_2;
  (void)a4_38;

  uint64_t r0, r1, r2, r3, r4;
  c1 += c0 >> 51;
  r0 = static_cast<uint64_t>(c0) & kMask51;
  c2 += c1 >> 51;
  r1 = static_cast<uint64_t>(c1) & kMask51;
  c3 += c2 >> 51;
  r2 = static_cast<uint64_t>(c2) & kMask51;
  c4 += c3 >> 51;
  r3 = static_cast<uint64_t>(c3) & kMask51;
  r0 += static_cast<uint64_t>(c4 >> 51) * 19;
  r4 = static_cast<uint64_t>(c4) & kMask51;

  r1 += r0 >> 51;
  r0 &= kMask51;
  return {{r0, r1, r2, r3, r4}};
}

inline Fe FeMul121666(const Fe& a) {
  static constexpr uint64_t kA24 = 121666;
  u128 c0 = u128(a.v[0]) * kA24;
  u128 c1 = u128(a.v[1]) * kA24 + (c0 >> 51);
  u128 c2 = u128(a.v[2]) * kA24 + (c1 >> 51);
  u128 c3 = u128(a.v[3]) * kA24 + (c2 >> 51);
  u128 c4 = u128(a.v[4]) * kA24 + (c3 >> 51);
  uint64_t r0 = (static_cast<uint64_t>(c0) & kMask51) +
                static_cast<uint64_t>(c4 >> 51) * 19;
  uint64_t r1 = (static_cast<uint64_t>(c1) & kMask51) + (r0 >> 51);
  r0 &= kMask51;
  return {{r0, r1, static_cast<uint64_t>(c2) & kMask51,
           static_cast<uint64_t>(c3) & kMask51,
           static_cast<uint64_t>(c4) & kMask51}};
}

inline void FeCSwap(Fe& a, Fe& b, uint64_t swap) {
  uint64_t mask = -swap;
  for (int i = 0; i < 5; ++i) {
    uint64_t t = mask & (a.v[i] ^ b.v[i]);
    a.v[i] ^= t;
    b.v[i] ^= t;
  }
}

inline Fe FeFromBytes(const uint8_t s[32]) {
  auto load64 = [](const uint8_t* p) -> uint64_t {
    uint64_t x;
    std::memcpy(&x, p, 8);
    return x;
  };
  uint64_t t0 = load64(s + 0);
  uint64_t t1 = load64(s + 8);
  uint64_t t2 = load64(s + 16);
  uint64_t t3 = load64(s + 24);
  Fe r;
  r.v[0] = t0 & kMask51;
  r.v[1] = ((t0 >> 51) | (t1 << 13)) & kMask51;
  r.v[2] = ((t1 >> 38) | (t2 << 26)) & kMask51;
  r.v[3] = ((t2 >> 25) | (t3 << 39)) & kMask51;
  r.v[4] = (t3 >> 12) & kMask51;  // clears top bit 255 per RFC 7748
  return r;
}

inline void FeToBytes(const Fe& f, uint8_t out[32]) {
  // Full carry reduction
  uint64_t h0 = f.v[0], h1 = f.v[1], h2 = f.v[2], h3 = f.v[3], h4 = f.v[4];
  uint64_t c;
  c = h0 >> 51;
  h0 &= kMask51;
  h1 += c;
  c = h1 >> 51;
  h1 &= kMask51;
  h2 += c;
  c = h2 >> 51;
  h2 &= kMask51;
  h3 += c;
  c = h3 >> 51;
  h3 &= kMask51;
  h4 += c;
  c = h4 >> 51;
  h4 &= kMask51;
  h0 += c * 19;
  c = h0 >> 51;
  h0 &= kMask51;
  h1 += c;
  c = h1 >> 51;
  h1 &= kMask51;
  h2 += c;
  c = h2 >> 51;
  h2 &= kMask51;
  h3 += c;
  c = h3 >> 51;
  h3 &= kMask51;
  h4 += c;
  c = h4 >> 51;
  h4 &= kMask51;
  h0 += c * 19;

  // Conditional subtraction of p = 2^255 - 19
  uint64_t q = (h0 + 19) >> 51;
  q = (h1 + q) >> 51;
  q = (h2 + q) >> 51;
  q = (h3 + q) >> 51;
  q = (h4 + q) >> 51;

  h0 += 19 * q;
  c = h0 >> 51;
  h0 &= kMask51;
  h1 += c;
  c = h1 >> 51;
  h1 &= kMask51;
  h2 += c;
  c = h2 >> 51;
  h2 &= kMask51;
  h3 += c;
  c = h3 >> 51;
  h3 &= kMask51;
  h4 += c;
  h4 &= kMask51;

  uint64_t s0 = h0 | (h1 << 51);
  uint64_t s1 = (h1 >> 13) | (h2 << 38);
  uint64_t s2 = (h2 >> 26) | (h3 << 25);
  uint64_t s3 = (h3 >> 39) | (h4 << 12);
  std::memcpy(out + 0, &s0, 8);
  std::memcpy(out + 8, &s1, 8);
  std::memcpy(out + 16, &s2, 8);
  std::memcpy(out + 24, &s3, 8);
}

inline Fe FeSqN(Fe a, int n) {
  for (int i = 0; i < n; ++i) a = FeSq(a);
  return a;
}

inline Fe FeInv(const Fe& z) {
  Fe z2 = FeSq(z);
  Fe z9 = FeMul(FeSqN(z2, 2), z);
  Fe z11 = FeMul(z9, z2);
  Fe z2_5_0 = FeMul(FeSq(z11), z9);
  Fe z2_10_0 = FeMul(FeSqN(z2_5_0, 5), z2_5_0);
  Fe z2_20_0 = FeMul(FeSqN(z2_10_0, 10), z2_10_0);
  Fe z2_40_0 = FeMul(FeSqN(z2_20_0, 20), z2_20_0);
  Fe z2_50_0 = FeMul(FeSqN(z2_40_0, 10), z2_10_0);
  Fe z2_100_0 = FeMul(FeSqN(z2_50_0, 50), z2_50_0);
  Fe z2_200_0 = FeMul(FeSqN(z2_100_0, 100), z2_100_0);
  Fe z2_250_0 = FeMul(FeSqN(z2_200_0, 50), z2_50_0);
  return FeMul(FeSqN(z2_250_0, 5), z11);
}

// Compute projective (X2, Z2) of Montgomery ladder k * u
inline void X25519Projective(const uint8_t k[32], const uint8_t u_bytes[32],
                             Fe& x2_out, Fe& z2_out) {
  Fe x1 = FeFromBytes(u_bytes);
  Fe x2 = FeOne();
  Fe z2 = FeZero();
  Fe x3 = x1;
  Fe z3 = FeOne();

  uint64_t swap = 0;
  for (int t = 254; t >= 0; --t) {
    uint64_t kt = (k[t >> 3] >> (t & 7)) & 1ULL;
    swap ^= kt;
    FeCSwap(x2, x3, swap);
    FeCSwap(z2, z3, swap);
    swap = kt;

    Fe A = FeAdd(x2, z2);
    Fe AA = FeSq(A);
    Fe B = FeSub(x2, z2);
    Fe BB = FeSq(B);
    Fe E = FeSub(AA, BB);
    Fe C = FeAdd(x3, z3);
    Fe D = FeSub(x3, z3);
    Fe DA = FeMul(D, A);
    Fe CB = FeMul(C, B);
    x3 = FeSq(FeAdd(DA, CB));
    z3 = FeMul(x1, FeSq(FeSub(DA, CB)));
    x2 = FeMul(AA, BB);
    z2 = FeMul(E, FeAdd(AA, FeMul121666(E)));
  }
  FeCSwap(x2, x3, swap);
  FeCSwap(z2, z3, swap);
  x2_out = x2;
  z2_out = z2;
}

// Fast AES-NI hash of (elem, share) -> 32-byte Curve25519 u-coordinate
inline void HashBlockAndShareToU(oc::block elem, int64_t share,
                                 uint8_t out[32]) {
  oc::block in0 = elem ^ oc::block(0x4543444850534930ULL,
                                   static_cast<uint64_t>(share));
  oc::block in1 = elem ^ oc::block(0x4543444850534931ULL,
                                   static_cast<uint64_t>(share));
  oc::block h0 = oc::mAesFixedKey.hashBlock(in0);
  oc::block h1 = oc::mAesFixedKey.hashBlock(in1);
  std::memcpy(out, &h0, 16);
  std::memcpy(out + 16, &h1, 16);
}

// Fast AES-NI hash of 32-byte shared secret -> 128-bit oc::block
inline oc::block HashPoint32ToBlock(const uint8_t pt[32]) {
  oc::block b0, b1;
  std::memcpy(&b0, pt, 16);
  std::memcpy(&b1, pt + 16, 16);
  return oc::mAesFixedKey.hashBlock(b0) ^
         oc::mAesFixedKey.hashBlock(b1 ^ oc::OneBlock);
}

struct NoHash {
  inline size_t operator()(const oc::block& v) const noexcept {
    return v.get<size_t>(0);
  }
};

inline size_t ComputeMaskBytes(size_t num_y, size_t num_x_total, size_t ssp) {
  uint64_t prod =
      static_cast<uint64_t>(num_y) * static_cast<uint64_t>(num_x_total);
  uint64_t bits = ssp + oc::log2ceil(std::max<uint64_t>(prod, 1));
  return std::min<size_t>(oc::divCeil(bits, 8), sizeof(oc::block));
}

// Batch-normalize (X[i], Z[i]) -> X[i] * Z[i]^{-1} using Montgomery's trick
// (1 FeInv per chunk instead of chunk_size FeInvs!).
void BatchNormalizeToBytes(const std::vector<Fe>& xs, const std::vector<Fe>& zs,
                           uint8_t* out_buf) {
  const size_t len = xs.size();
  if (len == 0) return;
  std::vector<Fe> prefix(len);
  prefix[0] = zs[0];
  for (size_t i = 1; i < len; ++i) {
    prefix[i] = FeMul(prefix[i - 1], zs[i]);
  }
  Fe inv_acc = FeInv(prefix[len - 1]);
  for (size_t i = len - 1; i > 0; --i) {
    Fe zi_inv = FeMul(inv_acc, prefix[i - 1]);
    FeToBytes(FeMul(xs[i], zi_inv), out_buf + i * 32);
    inv_acc = FeMul(inv_acc, zs[i]);
  }
  FeToBytes(FeMul(xs[0], inv_acc), out_buf);
}

void BatchNormalizeToHashes(const std::vector<Fe>& xs,
                            const std::vector<Fe>& zs, oc::block* out_hashes) {
  const size_t len = xs.size();
  if (len == 0) return;
  std::vector<Fe> prefix(len);
  prefix[0] = zs[0];
  for (size_t i = 1; i < len; ++i) {
    prefix[i] = FeMul(prefix[i - 1], zs[i]);
  }
  Fe inv_acc = FeInv(prefix[len - 1]);
  uint8_t pt[32];
  for (size_t i = len - 1; i > 0; --i) {
    Fe zi_inv = FeMul(inv_acc, prefix[i - 1]);
    FeToBytes(FeMul(xs[i], zi_inv), pt);
    out_hashes[i] = HashPoint32ToBlock(pt);
    inv_acc = FeMul(inv_acc, zs[i]);
  }
  FeToBytes(FeMul(xs[0], inv_acc), pt);
  out_hashes[0] = HashPoint32ToBlock(pt);
}

}  // namespace

EcdhPsi::EcdhPsi(oc::PRNG& prng) {
  prng.get(sk_.data(), sk_.size());
  // RFC 7748 clamping: clears both curve cofactor (8) and twist cofactor (4)
  sk_[0] &= 248;
  sk_[31] &= 127;
  sk_[31] |= 64;
}

void EcdhPsi::MaskBlocksSender(const std::vector<oc::block>& in,
                               const std::vector<int64_t>& shares,
                               std::vector<uint8_t>& out_buf) const {
  if (in.size() != shares.size()) {
    throw std::invalid_argument("MaskBlocksSender: size mismatch");
  }
  const size_t n = in.size();
  out_buf.resize(n * kPointSize);

  static constexpr size_t kBatch = 128;
#pragma omp parallel
  {
    std::vector<Fe> xs, zs;
    xs.reserve(kBatch);
    zs.reserve(kBatch);
#pragma omp for schedule(static)
    for (size_t base = 0; base < n; base += kBatch) {
      size_t len = std::min(kBatch, n - base);
      xs.resize(len);
      zs.resize(len);
      uint8_t u[32];
      for (size_t i = 0; i < len; ++i) {
        HashBlockAndShareToU(in[base + i], shares[base + i], u);
        X25519Projective(sk_.data(), u, xs[i], zs[i]);
      }
      BatchNormalizeToBytes(xs, zs, out_buf.data() + base * kPointSize);
    }
  }
}

void EcdhPsi::MaskBlocksRecv(const std::vector<oc::block>& in,
                             const std::vector<int64_t>& shares,
                             size_t cuckoosize,
                             std::vector<uint8_t>& out_buf) const {
  if (shares.size() < cuckoosize) {
    throw std::invalid_argument(
        "MaskBlocksRecv: shares smaller than cuckoosize");
  }
  const size_t n = in.size();
  out_buf.resize(n * 3 * kPointSize);

  static constexpr size_t kBatchItems = 64;  // 192 points per batch
#pragma omp parallel
  {
    std::vector<Fe> xs, zs;
    xs.reserve(kBatchItems * 3);
    zs.reserve(kBatchItems * 3);
#pragma omp for schedule(static)
    for (size_t base = 0; base < n; base += kBatchItems) {
      size_t items = std::min(kBatchItems, n - base);
      size_t pts = items * 3;
      xs.resize(pts);
      zs.resize(pts);
      uint8_t u[32];
      for (size_t i = 0; i < items; ++i) {
        for (int k = 1; k <= 3; ++k) {
          uint64_t h =
              GetHash(static_cast<size_t>(k), in[base + i]) % cuckoosize;
          HashBlockAndShareToU(in[base + i], shares[h], u);
          size_t idx = i * 3 + static_cast<size_t>(k - 1);
          X25519Projective(sk_.data(), u, xs[idx], zs[idx]);
        }
      }
      BatchNormalizeToBytes(xs, zs, out_buf.data() + base * 3 * kPointSize);
    }
  }
}

void EcdhPsi::MaskPointsToHashes(const std::vector<uint8_t>& in_buf,
                                 std::vector<oc::block>& out_hashes) const {
  const size_t n = in_buf.size() / kPointSize;
  out_hashes.resize(n);

  static constexpr size_t kBatch = 128;
#pragma omp parallel
  {
    std::vector<Fe> xs, zs;
    xs.reserve(kBatch);
    zs.reserve(kBatch);
#pragma omp for schedule(static)
    for (size_t base = 0; base < n; base += kBatch) {
      size_t len = std::min(kBatch, n - base);
      xs.resize(len);
      zs.resize(len);
      for (size_t i = 0; i < len; ++i) {
        X25519Projective(sk_.data(), in_buf.data() + (base + i) * kPointSize,
                         xs[i], zs[i]);
      }
      BatchNormalizeToHashes(xs, zs, out_hashes.data() + base);
    }
  }
}

coproto::task<void> EcdhPsiRecv(coproto::Socket& chl,
                                const std::vector<oc::block>& x, size_t size_y,
                                const std::vector<int64_t>& receivershares,
                                std::vector<int32_t>& intersection_out,
                                oc::PRNG& prng, size_t num_threads, size_t ssp) {
  EcdhPsi alice(prng);
  intersection_out.clear();

  size_t cuckoosize = static_cast<uint32_t>(size_y * 1.27);
  if (cuckoosize < size_y + 1) cuckoosize = size_y + 1;

  const size_t num_x = x.size();
  const size_t size_x = num_x * 3;
  const size_t mask_bytes = ComputeMaskBytes(cuckoosize, size_x, ssp);

  // Step 1: Compute and send H(x || share)^a
  std::vector<uint8_t> xbuffer;
  alice.MaskBlocksRecv(x, receivershares, cuckoosize, xbuffer);
  auto send_fu = chl.send(std::move(xbuffer)) | macoro::make_eager();

  // Step 2: Receive H(y || share)^b on the main channel
  std::vector<uint8_t> ybuffer(cuckoosize * EcdhPsi::kPointSize);
  co_await send_fu;
  co_await chl.recv(ybuffer);

  // Step 3: Compute H(y || share)^{b*a} -> 128-bit hashes
  std::vector<oc::block> y_hashes;
  alice.MaskPointsToHashes(ybuffer, y_hashes);

  // Step 4: Build dense_hash_map on y_hashes while receiving compressed
  // x_masked (mask_bytes per entry instead of 32 bytes!)
  oc::block mask = oc::ZeroBlock;
  for (size_t i = 0; i < mask_bytes; ++i) {
    mask.set<uint8_t>(i, 0xFF);
  }

  std::vector<uint8_t> x_masked_bytes(size_x * mask_bytes);

  if (num_threads < 2 || cuckoosize < 4096) {
    google::dense_hash_map<oc::block, uint8_t, NoHash> map;
    map.set_empty_key(oc::ZeroBlock);
    map.resize(cuckoosize);
    for (size_t i = 0; i < cuckoosize; ++i) {
      map.insert({y_hashes[i] & mask, 1});
    }
    co_await chl.recv(x_masked_bytes);

    oc::block h = oc::ZeroBlock;
    for (size_t i = 0; i < num_x; ++i) {
      for (size_t k = 0; k < 3; ++k) {
        size_t idx = i * 3 + k;
        std::memcpy(&h, x_masked_bytes.data() + idx * mask_bytes, mask_bytes);
        if (map.find(h) != map.end()) {
          intersection_out.push_back(static_cast<int32_t>(i));
          break;
        }
      }
    }
  } else {
    struct MtState {
      std::promise<void> recv_prom;
      std::shared_future<void> recv_fu;
      std::mutex merge_mtx;
      size_t num_threads;
      size_t bin_size;
      libdivide::libdivide_u32_t divider;
    };
    auto mt = std::make_unique<MtState>();
    mt->recv_fu = mt->recv_prom.get_future().share();
    mt->num_threads = num_threads;
    mt->bin_size = volePSI::Baxos::getBinSize(num_threads, cuckoosize, ssp);
    mt->divider =
        libdivide::libdivide_u32_gen(static_cast<uint32_t>(num_threads));

    std::vector<std::thread> workers(num_threads);
    for (size_t t = 0; t < num_threads; ++t) {
      workers[t] = std::thread([&, t]() {
        auto divider = mt->divider;
        google::dense_hash_map<oc::block, uint8_t, NoHash> map(mt->bin_size);
        map.set_empty_key(oc::ZeroBlock);

        for (size_t i = 0; i < cuckoosize; ++i) {
          uint32_t v = y_hashes[i].get<uint32_t>(0);
          uint32_t q = libdivide::libdivide_u32_do(v, &divider);
          v -= q * static_cast<uint32_t>(num_threads);
          if (v == t) {
            map.insert({y_hashes[i] & mask, 1});
          }
        }

        mt->recv_fu.get();

        std::vector<int32_t> local_hits;
        oc::block h = oc::ZeroBlock;
        const uint8_t* ptr = x_masked_bytes.data();
        for (size_t idx = 0; idx < size_x; ++idx) {
          std::memcpy(&h, ptr, mask_bytes);
          ptr += mask_bytes;
          uint32_t v = h.get<uint32_t>(0);
          uint32_t q = libdivide::libdivide_u32_do(v, &divider);
          v -= q * static_cast<uint32_t>(num_threads);
          if (v == t && map.find(h) != map.end()) {
            local_hits.push_back(static_cast<int32_t>(idx / 3));
          }
        }

        if (!local_hits.empty()) {
          std::lock_guard<std::mutex> lk(mt->merge_mtx);
          intersection_out.insert(intersection_out.end(), local_hits.begin(),
                                  local_hits.end());
        }
      });
    }

    co_await chl.recv(x_masked_bytes);
    mt->recv_prom.set_value();

    for (auto& th : workers) {
      th.join();
    }
    // Deduplicate in case two hash probes of the same x[i] hit
    std::sort(intersection_out.begin(), intersection_out.end());
    intersection_out.erase(
        std::unique(intersection_out.begin(), intersection_out.end()),
        intersection_out.end());
  }
}

coproto::task<void> EcdhPsiSend(coproto::Socket& chl,
                                const CuckooHash& cuckoo_hash, size_t size_x,
                                const std::vector<int64_t>& sendershares,
                                oc::PRNG& prng, size_t num_threads, size_t ssp) {
  (void)num_threads;
  EcdhPsi bob(prng);
  const size_t cuckoosize = cuckoo_hash.cuckoolen_;
  const size_t total_x = size_x * 3;
  const size_t mask_bytes = ComputeMaskBytes(cuckoosize, total_x, ssp);

  // Step 1: Receive H(x || share)^a asynchronously while computing H(y || share)^b
  std::vector<uint8_t> xbuffer(total_x * EcdhPsi::kPointSize);
  auto recv_fu = chl.recv(xbuffer) | macoro::make_eager();

  std::vector<uint8_t> ybuffer;
  bob.MaskBlocksSender(cuckoo_hash.bins_, sendershares, ybuffer);

  // Shuffle ybuffer by point
  std::vector<size_t> perm(cuckoosize);
  for (size_t i = 0; i < cuckoosize; ++i) perm[i] = i;
  std::mt19937_64 rng(prng.get<uint64_t>());
  std::shuffle(perm.begin(), perm.end(), rng);

  std::vector<uint8_t> yshuffled(ybuffer.size());
  for (size_t i = 0; i < cuckoosize; ++i) {
    std::memcpy(yshuffled.data() + i * EcdhPsi::kPointSize,
                ybuffer.data() + perm[i] * EcdhPsi::kPointSize,
                EcdhPsi::kPointSize);
  }

  co_await recv_fu;
  auto y_send_fu = chl.send(std::move(yshuffled)) | macoro::make_eager();

  // Step 2: Mask xbuffer -> H(x || share)^{a*b} hashes, shuffle each triple,
  // and compress to mask_bytes
  std::vector<oc::block> x_hashes;
  bob.MaskPointsToHashes(xbuffer, x_hashes);

  std::vector<uint8_t> x_compressed(total_x * mask_bytes);
  for (size_t idx = 0; idx < size_x; ++idx) {
    std::array<size_t, 3> p = {0, 1, 2};
    std::shuffle(p.begin(), p.end(), rng);
    for (size_t k = 0; k < 3; ++k) {
      std::memcpy(x_compressed.data() + (idx * 3 + k) * mask_bytes,
                  &x_hashes[idx * 3 + p[k]], mask_bytes);
    }
  }

  co_await y_send_fu;
  co_await chl.send(std::move(x_compressed));
}

}  // namespace pfrpsi
