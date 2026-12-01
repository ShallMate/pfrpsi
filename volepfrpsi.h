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
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Crypto/AES.h>
#include <cryptoTools/Crypto/PRNG.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace VOLEPFRPSI {

// Multiplicative inverse in GF(2^128) compatible with oc::block::gf128Mul.
oc::block Gf128Inv(oc::block x);

// Fast hardware AES-NI Davies-Meyer hash of an int64_t share to 128-bit block.
inline oc::block HashShare(int64_t share) {
  return oc::mAesFixedKey.hashBlock(
      oc::block(0x504652505349ULL, static_cast<uint64_t>(share)));
}

// OPRF/VOLE-based P^2FRPSI Receiver (Party 1) using native coproto::task
// coroutine, volePSI::RsOprfReceiver, mask compression, and multi-threaded
// google::dense_hash_map intersection.
coproto::task<void> PRFPSIRecv(coproto::Socket& chl,
                               oc::span<const oc::block> elem_hashes,
                               oc::span<const oc::block> A,
                               oc::span<const oc::block> C1,
                               oc::span<const int64_t> receivershares,
                               std::vector<int32_t>& intersection_out,
                               oc::PRNG& prng, size_t num_threads = 8,
                               size_t ssp = 40);

// OPRF/VOLE-based P^2FRPSI Sender (Party 0) using native coproto::task
// coroutine, volePSI::RsOprfSender, pipelined E transfer via chl.fork(),
// and Montgomery's trick batch GF(2^128) inversion.
coproto::task<void> PRFPSISend(coproto::Socket& chl,
                               oc::span<const oc::block> elem_hashes,
                               oc::span<const oc::block> B,
                               oc::span<const oc::block> C2,
                               oc::span<const int64_t> sendershares,
                               oc::PRNG& prng, size_t num_threads = 8,
                               size_t ssp = 40);

}  // namespace VOLEPFRPSI
