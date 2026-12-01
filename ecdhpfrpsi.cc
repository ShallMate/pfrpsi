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
#include <cryptoTools/Crypto/RandomOracle.h>
#include <omp.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <random>
#include <stdexcept>
#include <string>
#include <unordered_set>

namespace pfrpsi {

namespace {

std::vector<int32_t> GetIntersectionIdx(const std::vector<uint8_t>& y_buf,
                                        const std::vector<uint8_t>& x_buf,
                                        size_t point_size) {
  size_t num_y = y_buf.size() / point_size;
  size_t num_x_total = x_buf.size() / point_size;
  size_t num_x = num_x_total / 3;

  std::unordered_set<std::string> set;
  set.reserve(num_y * 2);
  for (size_t i = 0; i < num_y; ++i) {
    set.emplace(reinterpret_cast<const char*>(y_buf.data() + i * point_size),
                point_size);
  }

  std::vector<int32_t> ret(num_x, -1);
#pragma omp parallel for schedule(static) if (num_x >= 1024)
  for (size_t i = 0; i < num_x; ++i) {
    for (size_t k = 0; k < 3; ++k) {
      size_t idx = i * 3 + k;
      std::string key(
          reinterpret_cast<const char*>(x_buf.data() + idx * point_size),
          point_size);
      if (set.count(key) != 0) {
        ret[i] = static_cast<int32_t>(i);
        break;
      }
    }
  }

  ret.erase(std::remove(ret.begin(), ret.end(), -1), ret.end());
  return ret;
}

inline oc::REccPoint HashBlockAndShareToPoint(oc::block elem, int64_t share) {
  oc::RandomOracle ro(oc::REccPoint::fromHashLength);
  ro.Update(elem);
  ro.Update(share);
  std::array<uint8_t, oc::REccPoint::fromHashLength> digest;
  ro.Final(digest);
  return oc::REccPoint::fromHash(digest.data());
}

}  // namespace

EcdhPsi::EcdhPsi(oc::PRNG& prng) {
  oc::REccNumber sk(prng);
  sk_bytes_.resize(sk.sizeBytes());
  sk.toBytes(sk_bytes_.data());
}

void EcdhPsi::MaskBlocksSender(const std::vector<oc::block>& in,
                               const std::vector<int64_t>& shares,
                               std::vector<uint8_t>& out_buf) const {
  if (in.size() != shares.size()) {
    throw std::invalid_argument("MaskBlocksSender: size mismatch");
  }
  const size_t n = in.size();
  out_buf.resize(n * kPointSize);

#pragma omp parallel
  {
    thread_local oc::REllipticCurve tl_curve;
    (void)tl_curve;
    oc::REccNumber sk;
    sk.fromBytes(sk_bytes_.data());

#pragma omp for schedule(static)
    for (size_t idx = 0; idx < n; ++idx) {
      oc::REccPoint pt = HashBlockAndShareToPoint(in[idx], shares[idx]);
      pt *= sk;
      pt.toBytes(out_buf.data() + idx * kPointSize);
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

#pragma omp parallel
  {
    thread_local oc::REllipticCurve tl_curve;
    (void)tl_curve;
    oc::REccNumber sk;
    sk.fromBytes(sk_bytes_.data());

#pragma omp for schedule(static)
    for (size_t idx = 0; idx < n; ++idx) {
      for (int i = 1; i <= 3; ++i) {
        uint64_t h = GetHash(static_cast<size_t>(i), in[idx]) % cuckoosize;
        oc::REccPoint pt = HashBlockAndShareToPoint(in[idx], shares[h]);
        pt *= sk;
        size_t out_idx = idx * 3 + static_cast<size_t>(i - 1);
        pt.toBytes(out_buf.data() + out_idx * kPointSize);
      }
    }
  }
}

void EcdhPsi::MaskSerializedPoints(const std::vector<uint8_t>& in_buf,
                                   std::vector<uint8_t>& out_buf) const {
  const size_t n = in_buf.size() / kPointSize;
  out_buf.resize(in_buf.size());

#pragma omp parallel
  {
    thread_local oc::REllipticCurve tl_curve;
    (void)tl_curve;
    oc::REccNumber sk;
    sk.fromBytes(sk_bytes_.data());

#pragma omp for schedule(static)
    for (size_t idx = 0; idx < n; ++idx) {
      oc::REccPoint pt;
      pt.fromBytes(const_cast<uint8_t*>(in_buf.data() + idx * kPointSize));
      pt *= sk;
      pt.toBytes(out_buf.data() + idx * kPointSize);
    }
  }
}

coproto::task<void> EcdhPsiRecv(coproto::Socket& chl,
                                const std::vector<oc::block>& x, size_t size_y,
                                const std::vector<int64_t>& receivershares,
                                std::vector<int32_t>& intersection_out,
                                oc::PRNG& prng) {
  EcdhPsi alice(prng);
  size_t cuckoosize = static_cast<uint32_t>(size_y * 1.27);
  if (cuckoosize < size_y + 1) cuckoosize = size_y + 1;

  const size_t size_x = x.size() * 3;
  std::vector<uint8_t> xbuffer;
  alice.MaskBlocksRecv(x, receivershares, cuckoosize, xbuffer);

  // Send H(id || share)^a
  co_await chl.send(std::move(xbuffer));
  co_await chl.flush();

  // Receive H(y || share)^b (shuffled)
  std::vector<uint8_t> ybuffer(cuckoosize * EcdhPsi::kPointSize);
  co_await chl.recv(ybuffer);

  // Compute H(y || share)^{b * a}
  std::vector<uint8_t> y_masked;
  alice.MaskSerializedPoints(ybuffer, y_masked);

  // Receive H(x || share)^{a * b} (shuffled within each triple)
  std::vector<uint8_t> x_masked(size_x * EcdhPsi::kPointSize);
  co_await chl.recv(x_masked);

  intersection_out = GetIntersectionIdx(y_masked, x_masked, EcdhPsi::kPointSize);
}

coproto::task<void> EcdhPsiSend(coproto::Socket& chl,
                                const CuckooHash& cuckoo_hash, size_t size_x,
                                const std::vector<int64_t>& sendershares,
                                oc::PRNG& prng) {
  EcdhPsi bob(prng);
  const size_t cuckoosize = cuckoo_hash.cuckoolen_;
  const size_t total_x = size_x * 3;

  // Compute H(y_bin || share)^b
  std::vector<uint8_t> ybuffer;
  bob.MaskBlocksSender(cuckoo_hash.bins_, sendershares, ybuffer);

  // Receive H(x || share)^a
  std::vector<uint8_t> xbuffer(total_x * EcdhPsi::kPointSize);
  co_await chl.recv(xbuffer);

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

  // Send shuffled H(y || share)^b
  co_await chl.send(std::move(yshuffled));
  co_await chl.flush();

  // Mask xbuffer -> H(x || share)^{a * b}
  std::vector<uint8_t> x_masked;
  bob.MaskSerializedPoints(xbuffer, x_masked);

  // Shuffle each group of 3 points
  for (size_t idx = 0; idx < size_x; ++idx) {
    std::array<size_t, 3> p = {0, 1, 2};
    std::shuffle(p.begin(), p.end(), rng);
    std::array<uint8_t, 3 * EcdhPsi::kPointSize> tmp;
    uint8_t* base = x_masked.data() + idx * 3 * EcdhPsi::kPointSize;
    for (size_t k = 0; k < 3; ++k) {
      std::memcpy(tmp.data() + k * EcdhPsi::kPointSize,
                  base + p[k] * EcdhPsi::kPointSize, EcdhPsi::kPointSize);
    }
    std::memcpy(base, tmp.data(), tmp.size());
  }

  // Send H(x || share)^{a * b}
  co_await chl.send(std::move(x_masked));
  co_await chl.flush();
}

}  // namespace pfrpsi
