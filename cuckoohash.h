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

#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Crypto/PRNG.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace pfrpsi {

inline uint64_t GetHash(size_t idx, oc::block code) {
  uint64_t aligned_u64 = 0;
  std::memcpy(&aligned_u64,
              reinterpret_cast<const uint8_t*>(&code) + idx * 2,
              sizeof(aligned_u64));
  return aligned_u64;
}

class CuckooHash {
 public:
  explicit CuckooHash(size_t num_items)
      : cuckoosize_(num_items),
        cuckoolen_(static_cast<uint32_t>(cuckoosize_ * 1.27)) {
    if (cuckoosize_ == 0) {
      throw std::invalid_argument("cuckoosize must be positive");
    }
    if (cuckoolen_ < cuckoosize_ + 1) {
      cuckoolen_ = static_cast<uint32_t>(cuckoosize_ + 1);
    }
    bins_.resize(cuckoolen_, oc::ZeroBlock);
    hash_index_.resize(cuckoolen_, empty_);
    item_index_.resize(cuckoolen_, -1);
  }

  void Insert(std::vector<oc::block> inputs) {
    if (cuckoosize_ != inputs.size()) {
      throw std::invalid_argument("CuckooHash::Insert: input size mismatch");
    }
    std::fill(hash_index_.begin(), hash_index_.end(), empty_);
    std::fill(item_index_.begin(), item_index_.end(), -1);

    for (size_t i = 0; i < cuckoosize_; ++i) {
      oc::block cur_key = inputs[i];
      int64_t cur_item_idx = static_cast<int64_t>(i);
      uint8_t old_hash_id = 1;
      size_t j = 0;
      for (; j < maxiter_; ++j) {
        uint64_t h = GetHash(old_hash_id, cur_key) % cuckoolen_;
        if (hash_index_[h] == empty_) {
          hash_index_[h] = old_hash_id;
          bins_[h] = cur_key;
          item_index_[h] = cur_item_idx;
          break;
        } else {
          std::swap(cur_key, bins_[h]);
          std::swap(old_hash_id, hash_index_[h]);
          std::swap(cur_item_idx, item_index_[h]);
          old_hash_id = static_cast<uint8_t>(old_hash_id % 3 + 1);
        }
      }
      if (j == maxiter_) {
        throw std::runtime_error("CuckooHash insert failed at item " +
                                 std::to_string(i));
      }
    }
  }

  void FillRandom(oc::PRNG& prng) {
    for (size_t idx = 0; idx < bins_.size(); ++idx) {
      if (hash_index_[idx] == empty_) {
        bins_[idx] = prng.get<oc::block>();
      }
    }
  }

  std::vector<oc::block> bins_;
  std::vector<uint8_t> hash_index_;
  // Original index of the item stored in each bin, or -1 if empty/dummy.
  std::vector<int64_t> item_index_;
  size_t cuckoosize_;
  uint32_t cuckoolen_;

 private:
  const uint8_t empty_ = 0;
  const size_t maxiter_ = 500;
};

}  // namespace pfrpsi
