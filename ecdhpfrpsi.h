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

#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <cryptoTools/Crypto/RCurve.h>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "cuckoohash.h"

namespace pfrpsi {

class EcdhPsi {
 public:
  explicit EcdhPsi(oc::PRNG& prng);

  static constexpr size_t kPointSize = oc::REccPoint::size;

  void MaskBlocksSender(const std::vector<oc::block>& in,
                        const std::vector<int64_t>& shares,
                        std::vector<uint8_t>& out_buf) const;

  void MaskBlocksRecv(const std::vector<oc::block>& in,
                      const std::vector<int64_t>& shares, size_t cuckoosize,
                      std::vector<uint8_t>& out_buf) const;

  void MaskSerializedPoints(const std::vector<uint8_t>& in_buf,
                            std::vector<uint8_t>& out_buf) const;

 private:
  oc::REllipticCurve curve_;
  std::vector<uint8_t> sk_bytes_;
};

// DH-based P^2FRPSI Receiver (Party 1) as a native coproto::task coroutine.
coproto::task<void> EcdhPsiRecv(coproto::Socket& chl,
                                const std::vector<oc::block>& x, size_t size_y,
                                const std::vector<int64_t>& receivershares,
                                std::vector<int32_t>& intersection_out,
                                oc::PRNG& prng);

// DH-based P^2FRPSI Sender (Party 0) as a native coproto::task coroutine.
coproto::task<void> EcdhPsiSend(coproto::Socket& chl,
                                const CuckooHash& cuckoo_hash, size_t size_x,
                                const std::vector<int64_t>& sendershares,
                                oc::PRNG& prng);

}  // namespace pfrpsi
