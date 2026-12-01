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

#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/TwoChooseOne/SoftSpokenOT/SoftSpokenShOtExt.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pfrpsi {

enum class BeaverMode {
  // Genuine 2-party OT-based Beaver triple generation via libOTe SoftSpokenShOt.
  OT,
  // Fast correlated-PRNG Beaver triple provider (mirrors SPU Semi2k's default
  // TrustedFirstParty mode for large-scale online benchmarking).
  TrustedDealer,
};

// 2-party Semi2k MPC engine over Z_{2^64} (arithmetic) + Boolean GMW,
// built natively as C++20 coproto::task<> coroutines on libOTe + coproto.
class Semi2kContext {
 public:
  static constexpr int kFxpBits = 18;  // Matches SPU FM64 default fraction bits
  static constexpr int64_t kFxpScale = int64_t(1) << kFxpBits;

  Semi2kContext(int party, coproto::Socket& sock, oc::block prng_seed,
                BeaverMode mode = BeaverMode::OT,
                oc::block dealer_seed = oc::block(0x123456789abcdef0ULL,
                                                  0xfedcba9876543210ULL));

  int party() const { return party_; }
  coproto::Socket& socket() { return sock_; }
  oc::PRNG& prng() { return prng_; }
  BeaverMode beaver_mode() const { return mode_; }

  // Symmetric exchange of uint64_t vectors over coproto::Socket.
  coproto::task<std::vector<uint64_t>> ExchangeU64(
      const std::vector<uint64_t>& send_buf);

  // One-way send/recv helpers.
  coproto::task<void> SendU64(const std::vector<uint64_t>& buf);
  coproto::task<std::vector<uint64_t>> RecvU64(size_t count);

  // Reveal arithmetic shares to both parties or to party 0 (Sender).
  coproto::task<std::vector<uint64_t>> RevealA(
      const std::vector<uint64_t>& share);
  coproto::task<std::vector<uint64_t>> RevealAToSender(
      const std::vector<uint64_t>& share);

  // Boolean Beaver AND on bit-packed uint64_t vectors (64 bits per word).
  coproto::task<std::vector<uint64_t>> BoolAnd(const std::vector<uint64_t>& x,
                                               const std::vector<uint64_t>& y);

  // 32-bit signed comparison on n pairs where party 0 holds x[i] and
  // party 1 holds y[i]. Outputs bit-packed Boolean shares (ceil(n/64) words)
  // for gt = (x > y) and lt = (x < y).
  coproto::task<void> Compare32(const std::vector<int32_t>& local_vals,
                                size_t n, std::vector<uint64_t>& gt_bits,
                                std::vector<uint64_t>& lt_bits);

  // Bit-packed Boolean shares -> Arithmetic shares in Z_{2^64} of {0, 1}.
  coproto::task<std::vector<uint64_t>> B2A(const std::vector<uint64_t>& bits,
                                           size_t n);

  // Arithmetic Beaver multiplication over Z_{2^64}.
  coproto::task<std::vector<uint64_t>> MulA(const std::vector<uint64_t>& x,
                                            const std::vector<uint64_t>& y);

  // Fixed-point multiplication: TruncA(MulA(x, y), kFxpBits).
  coproto::task<std::vector<uint64_t>> MulFxp(const std::vector<uint64_t>& x,
                                              const std::vector<uint64_t>& y);

  // Local Semi2k arithmetic right-shift truncation by `shift` bits.
  std::vector<uint64_t> TruncA(const std::vector<uint64_t>& x, int shift) const;

  // Compare two arithmetic-shared signed 64-bit vectors: returns bit-packed
  // Boolean shares of (x >= y), i.e., 1 ^ MSB_64(x - y).
  coproto::task<std::vector<uint64_t>> CompareGE64(
      const std::vector<uint64_t>& x, const std::vector<uint64_t>& y);

  // Helper: convert double to fixed-point int64_t (scaled by 2^kFxpBits).
  static uint64_t ToFxp(double v) {
    return static_cast<uint64_t>(static_cast<int64_t>(v * kFxpScale));
  }

 private:
  struct BoolTriples {
    std::vector<uint64_t> a;
    std::vector<uint64_t> b;
    std::vector<uint64_t> c;
  };

  struct ArithTriples {
    std::vector<uint64_t> a;
    std::vector<uint64_t> b;
    std::vector<uint64_t> c;
  };

  coproto::task<void> EnsureOtInit();
  coproto::task<BoolTriples> GenBoolTriples(size_t num_words);
  coproto::task<ArithTriples> GenArithTriples(size_t count);

  coproto::task<std::vector<uint64_t>> PrefixCarryOut(
      const std::vector<std::vector<uint64_t>>& a_planes,
      const std::vector<std::vector<uint64_t>>& b_planes,
      const std::vector<std::vector<uint64_t>>* eq_planes,
      std::vector<uint64_t>* eq_out);

  int party_;
  coproto::Socket& sock_;
  oc::PRNG prng_;
  BeaverMode mode_;
  oc::PRNG dealer_prng_;
  oc::SoftSpokenShOtSender<> ot_sender_;
  oc::SoftSpokenShOtReceiver<> ot_recver_;
  bool ot_initialized_ = false;
};

}  // namespace pfrpsi
