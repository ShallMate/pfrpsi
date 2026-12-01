// Copyright 2024 Guowei Ling.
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

#include "volepfrpsi.h"

#include <coproto/Common/macoro.h>
#include <immintrin.h>
#include <omp.h>
#include <sparsehash/dense_hash_map>
#include <volePSI/Paxos.h>
#include <volePSI/RsOprf.h>
#include <libdivide.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace VOLEPFRPSI {

namespace {

inline oc::block Gf128SquareN(oc::block x, int n) {
  for (int i = 0; i < n; ++i) {
    x = x.gf128Mul(x);
  }
  return x;
}

struct NoHash {
  inline size_t operator()(const oc::block& v) const noexcept {
    return v.get<size_t>(0);
  }
};

// Montgomery's trick: invert n non-zero GF(2^128) elements using 1 Gf128Inv
// and 3*(n-1) gf128Mul per thread.
void BatchGf128Inv(oc::span<const oc::block> in, oc::span<oc::block> out,
                   size_t num_threads) {
  const size_t n = in.size();
  if (n == 0) return;
  size_t threads = std::max<size_t>(1, std::min(num_threads, n));

#pragma omp parallel num_threads(static_cast<int>(threads))
  {
    size_t tid = static_cast<size_t>(omp_get_thread_num());
    size_t nthr = static_cast<size_t>(omp_get_num_threads());
    size_t begin = tid * n / nthr;
    size_t end = (tid + 1) * n / nthr;
    size_t len = end - begin;
    if (len > 0) {
      std::vector<oc::block> prefix(len);
      prefix[0] = (in[begin] == oc::ZeroBlock) ? oc::OneBlock : in[begin];
      for (size_t i = 1; i < len; ++i) {
        oc::block val =
            (in[begin + i] == oc::ZeroBlock) ? oc::OneBlock : in[begin + i];
        prefix[i] = prefix[i - 1].gf128Mul(val);
      }

      oc::block inv_acc = Gf128Inv(prefix[len - 1]);
      for (size_t i = len - 1; i > 0; --i) {
        oc::block val =
            (in[begin + i] == oc::ZeroBlock) ? oc::OneBlock : in[begin + i];
        out[begin + i] =
            (in[begin + i] == oc::ZeroBlock) ? oc::ZeroBlock
                                             : inv_acc.gf128Mul(prefix[i - 1]);
        inv_acc = inv_acc.gf128Mul(val);
      }
      out[begin] = (in[begin] == oc::ZeroBlock) ? oc::ZeroBlock : inv_acc;
    }
  }
}

void ComputeE(oc::span<const oc::block> C1,
              oc::span<const int64_t> receivershares,
              oc::span<oc::block> e_buf, size_t num_threads) {
  const size_t n = e_buf.size();
#pragma omp parallel for schedule(static) num_threads(static_cast<int>(num_threads)) if (n >= 4096)
  for (size_t i = 0; i < n; ++i) {
    e_buf[i] = C1[i] ^ HashShare(receivershares[i]);
  }
}

void XorInplace(oc::span<oc::block> dst, oc::span<const oc::block> src,
                size_t num_threads) {
  const size_t n = dst.size();
#pragma omp parallel for schedule(static) num_threads(static_cast<int>(num_threads)) if (n >= 4096)
  for (size_t i = 0; i < n; ++i) {
    dst[i] = dst[i] ^ src[i];
  }
}

void RecoverAndCompressSenderMasks(oc::span<const oc::block> e_buf,
                                   oc::span<const int64_t> sendershares,
                                   oc::span<const oc::block> C2,
                                   oc::span<const oc::block> b_inv,
                                   oc::span<oc::block> sender_masks,
                                   oc::span<uint8_t> compressed,
                                   size_t mask_bytes, size_t num_threads) {
  const size_t n = sender_masks.size();
#pragma omp parallel for schedule(static) num_threads(static_cast<int>(num_threads)) if (n >= 4096)
  for (size_t i = 0; i < n; ++i) {
    oc::block res = e_buf[i] ^ HashShare(sendershares[i]) ^ C2[i];
    oc::block a_rec = res.gf128Mul(b_inv[i]);
    oc::block masked = sender_masks[i] ^ a_rec;
    std::memcpy(compressed.data() + i * mask_bytes, &masked, mask_bytes);
  }
}

inline size_t ComputeMaskBytes(size_t sender_size, size_t receiver_size,
                               size_t ssp) {
  uint64_t prod = static_cast<uint64_t>(sender_size) *
                  static_cast<uint64_t>(receiver_size);
  uint64_t bits = ssp + oc::log2ceil(std::max<uint64_t>(prod, 1));
  return std::min<size_t>(oc::divCeil(bits, 8), sizeof(oc::block));
}

}  // namespace

oc::block Gf128Inv(oc::block x) {
  if (x == oc::ZeroBlock) {
    return oc::ZeroBlock;
  }
  oc::block a1 = x;
  oc::block a2 = Gf128SquareN(a1, 1).gf128Mul(a1);
  oc::block a4 = Gf128SquareN(a2, 2).gf128Mul(a2);
  oc::block a8 = Gf128SquareN(a4, 4).gf128Mul(a4);
  oc::block a16 = Gf128SquareN(a8, 8).gf128Mul(a8);
  oc::block a32 = Gf128SquareN(a16, 16).gf128Mul(a16);
  oc::block a64 = Gf128SquareN(a32, 32).gf128Mul(a32);

  oc::block t = Gf128SquareN(a64, 32).gf128Mul(a32);
  t = Gf128SquareN(t, 16).gf128Mul(a16);
  t = Gf128SquareN(t, 8).gf128Mul(a8);
  t = Gf128SquareN(t, 4).gf128Mul(a4);
  t = Gf128SquareN(t, 2).gf128Mul(a2);
  t = Gf128SquareN(t, 1).gf128Mul(a1);
  return t.gf128Mul(t);
}

coproto::task<void> PRFPSIRecv(coproto::Socket& chl,
                               oc::span<const oc::block> elem_hashes,
                               oc::span<const oc::block> A,
                               oc::span<const oc::block> C1,
                               oc::span<const int64_t> receivershares,
                               std::vector<int32_t>& intersection_out,
                               oc::PRNG& prng, size_t num_threads, size_t ssp) {
  const size_t n = elem_hashes.size();
  if (receivershares.size() < n || A.size() < n || C1.size() < n) {
    throw std::invalid_argument("PRFPSIRecv: input vector size mismatch");
  }
  intersection_out.clear();

  // Step 1: Compute E[i] = C1[i] ^ H(receivershares[i]) and send asynchronously
  // on a forked channel so it pipelines with RsOprf!
  auto e_buf = std::vector<oc::block>(n);
  ComputeE(C1, receivershares, e_buf, num_threads);
  auto e_fork = chl.fork();
  auto e_send_fu = e_fork.send(std::move(e_buf)) | macoro::make_eager();

  // Step 2: Run volePSI::RsOprfReceiver (internally pipelines SilentVole + Baxos)
  auto my_hashes = std::vector<oc::block>(n);
  auto oprf_recver = volePSI::RsOprfReceiver{};
  oprf_recver.mMalicious = false;
  oprf_recver.mSsp = ssp;
  co_await oprf_recver.receive(elem_hashes, my_hashes, prng, chl, num_threads);

  // Mask OPRF outputs with A[i]
  XorInplace(my_hashes, A, num_threads);

  // Wait for E transfer to finish
  co_await e_send_fu;

  // Step 3: Receive truncated sender masks while building partitioned
  // google::dense_hash_map in parallel (same architecture as volePSI::RsPsi).
  const size_t mask_bytes = ComputeMaskBytes(n, n, ssp);
  oc::block mask = oc::ZeroBlock;
  for (size_t i = 0; i < mask_bytes; ++i) {
    mask.set<uint8_t>(i, 0xFF);
  }

  auto their_hashes = std::vector<uint8_t>(n * mask_bytes);
  static constexpr size_t kBatchSize = 128;

  if (num_threads < 2 || n < 4096) {
    google::dense_hash_map<oc::block, uint32_t, NoHash> map;
    map.set_empty_key(oc::ZeroBlock);
    map.resize(n);
    for (size_t i = 0; i < n; ++i) {
      map.insert({my_hashes[i] & mask, static_cast<uint32_t>(i)});
    }
    co_await chl.recv(their_hashes);

    oc::block h = oc::ZeroBlock;
    const uint8_t* ptr = their_hashes.data();
    for (size_t i = 0; i < n; ++i) {
      std::memcpy(&h, ptr, mask_bytes);
      ptr += mask_bytes;
      auto it = map.find(h);
      if (it != map.end()) {
        intersection_out.push_back(static_cast<int32_t>(it->second));
      }
    }
  } else {
    struct MultiThreadState {
      std::promise<void> recv_prom;
      std::shared_future<void> recv_fu;
      std::mutex merge_mtx;
      size_t num_threads;
      size_t bin_size;
      libdivide::libdivide_u32_t divider;
    };
    auto mt = std::make_unique<MultiThreadState>();
    mt->recv_fu = mt->recv_prom.get_future().share();
    mt->num_threads = num_threads;
    mt->bin_size = volePSI::Baxos::getBinSize(num_threads, n, ssp);
    mt->divider = libdivide::libdivide_u32_gen(static_cast<uint32_t>(num_threads));

    std::vector<std::thread> workers(num_threads);
    for (size_t t = 0; t < num_threads; ++t) {
      workers[t] = std::thread([&, t]() {
        auto divider = mt->divider;
        google::dense_hash_map<oc::block, uint32_t, NoHash> map(mt->bin_size);
        map.set_empty_key(oc::ZeroBlock);

        std::array<std::pair<oc::block, uint32_t>, kBatchSize> batch;
        for (size_t i = 0; i < n;) {
          size_t j = 0;
          while (j != kBatchSize && i < n) {
            uint32_t v = my_hashes[i].get<uint32_t>(0);
            uint32_t q = libdivide::libdivide_u32_do(v, &divider);
            v -= q * static_cast<uint32_t>(num_threads);
            if (v == t) {
              batch[j++] = {my_hashes[i] & mask, static_cast<uint32_t>(i)};
            }
            ++i;
          }
          map.insert(batch.begin(), batch.begin() + j);
        }

        // Wait until sender masks have arrived
        mt->recv_fu.get();

        std::vector<int32_t> local_hits;
        oc::block h = oc::ZeroBlock;
        const uint8_t* ptr = their_hashes.data();
        for (size_t i = 0; i < n; ++i) {
          std::memcpy(&h, ptr, mask_bytes);
          ptr += mask_bytes;
          uint32_t v = h.get<uint32_t>(0);
          uint32_t q = libdivide::libdivide_u32_do(v, &divider);
          v -= q * static_cast<uint32_t>(num_threads);
          if (v == t) {
            auto it = map.find(h);
            if (it != map.end()) {
              local_hits.push_back(static_cast<int32_t>(it->second));
            }
          }
        }

        if (!local_hits.empty()) {
          std::lock_guard<std::mutex> lk(mt->merge_mtx);
          intersection_out.insert(intersection_out.end(), local_hits.begin(),
                                  local_hits.end());
        }
      });
    }

    co_await chl.recv(their_hashes);
    mt->recv_prom.set_value();

    for (auto& th : workers) {
      th.join();
    }
  }
}

coproto::task<void> PRFPSISend(coproto::Socket& chl,
                               oc::span<const oc::block> elem_hashes,
                               oc::span<const oc::block> B,
                               oc::span<const oc::block> C2,
                               oc::span<const int64_t> sendershares,
                               oc::PRNG& prng, size_t num_threads, size_t ssp) {
  const size_t n = elem_hashes.size();
  if (sendershares.size() < n || B.size() < n || C2.size() < n) {
    throw std::invalid_argument("PRFPSISend: input vector size mismatch");
  }

  // Step 1: Receive E asynchronously on forked channel while running RsOprf
  auto e_buf = std::vector<oc::block>(n);
  auto e_fork = chl.fork();
  auto e_recv_fu = e_fork.recv(e_buf) | macoro::make_eager();

  // Step 2: Run volePSI::RsOprfSender
  auto oprf_sender = volePSI::RsOprfSender{};
  oprf_sender.mMalicious = false;
  oprf_sender.mSsp = ssp;
  co_await oprf_sender.send(n, prng, chl, num_threads);

  // Evaluate OPRF on Sender's items
  auto sender_masks = std::vector<oc::block>(n);
  oprf_sender.eval(elem_hashes, sender_masks, num_threads);

  // Step 3: Batch-invert B[0..n-1] via Montgomery's trick (1 inv per thread)
  auto b_inv = std::vector<oc::block>(n);
  BatchGf128Inv(B.subspan(0, n), b_inv, num_threads);

  // Wait for E to arrive, recover A'[i], combine with OPRF mask, and compress
  co_await e_recv_fu;

  const size_t mask_bytes = ComputeMaskBytes(n, n, ssp);
  auto compressed = std::vector<uint8_t>(n * mask_bytes);
  RecoverAndCompressSenderMasks(e_buf, sendershares, C2, b_inv, sender_masks,
                                compressed, mask_bytes, num_threads);
  co_await chl.send(std::move(compressed));
}

}  // namespace VOLEPFRPSI
