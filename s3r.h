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

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "semi2k.h"

namespace pfrpsi {

enum class PredOp { GT, GE, LT, LE, EQ, ANY };
enum class ConnOp { AND, OR };
enum class S3RMode { Formula, Threshold };

struct S3RReceiverInput {
  size_t n = 0;
  size_t dnum = 0;
  S3RMode mode = S3RMode::Formula;
  std::vector<int32_t> predicates;  // length dnum
  std::vector<PredOp> ops;          // length dnum
  std::vector<ConnOp> conns;        // length dnum - 1 (used when Formula)
  int32_t threshold = 1;            // used when Threshold
};

struct S3RSenderInput {
  size_t n = 0;
  size_t dnum = 0;
  S3RMode mode = S3RMode::Formula;
  // Row-major n x dnum feature matrix: features[i * dnum + j]
  std::vector<int32_t> features;
};

// Runs the Sender side (Party 0) of S3R / S3R_t as a coproto::task coroutine.
coproto::task<std::vector<int64_t>> RunS3RSender(Semi2kContext& ctx,
                                                 const S3RSenderInput& input);

// Runs the Receiver side (Party 1) of S3R / S3R_t as a coproto::task coroutine.
coproto::task<std::vector<int64_t>> RunS3RReceiver(
    Semi2kContext& ctx, const S3RReceiverInput& input);

// Plaintext reference evaluator for verification.
std::vector<uint8_t> EvalS3RPlaintext(const S3RSenderInput& sender_in,
                                      const S3RReceiverInput& receiver_in);

std::string PredOpToString(PredOp op);
std::string ConnOpToString(ConnOp op);

}  // namespace pfrpsi
