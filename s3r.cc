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

#include "s3r.h"

#include <omp.h>

#include <array>
#include <stdexcept>

namespace pfrpsi {

namespace {

template <typename Fn>
void ParallelFor(size_t n, Fn&& fn) {
#pragma omp parallel for schedule(static) if (n >= 4096)
  for (size_t i = 0; i < n; ++i) {
    fn(i);
  }
}

std::array<double, 3> GetPredPolyCoeffs(PredOp op) {
  switch (op) {
    case PredOp::GT:
      return {0.0, 2.0, -1.0};
    case PredOp::GE:
      return {1.0, 0.5, -0.5};
    case PredOp::LT:
      return {0.0, -0.5, 0.5};
    case PredOp::LE:
      return {1.0, -2.0, 1.0};
    case PredOp::EQ:
      return {1.0, -1.5, 0.5};
    case PredOp::ANY:
      return {1.0, 0.0, 0.0};
  }
  throw std::invalid_argument("Unknown PredOp");
}

std::array<int64_t, 2> GetConnCoeffs(ConnOp op) {
  switch (op) {
    case ConnOp::AND:
      return {0, 1};
    case ConnOp::OR:
      return {1, -1};
  }
  throw std::invalid_argument("Unknown ConnOp");
}

coproto::task<std::vector<int64_t>> RunS3RImpl(
    Semi2kContext& ctx, size_t n, size_t dnum, S3RMode mode,
    std::vector<int32_t> flat_vals, const std::vector<PredOp>* ops,
    const std::vector<ConnOp>* conns, int32_t threshold) {
  if (n == 0 || dnum == 0) {
    throw std::invalid_argument("S3R: n and dnum must be positive");
  }
  const int party = ctx.party();
  const size_t total = n * dnum;

  // Step 1: COMPARE — 32-bit signed (x > y) and (x < y)
  std::vector<uint64_t> gt_bits, lt_bits;
  co_await ctx.Compare32(flat_vals, total, gt_bits, lt_bits);

  auto gt_a = co_await ctx.B2A(gt_bits, total);
  auto lt_a = co_await ctx.B2A(lt_bits, total);

  std::vector<uint64_t> res(total);
  ParallelFor(total, [&](size_t i) { res[i] = gt_a[i] + 2ULL * lt_a[i]; });

  auto res_sq = co_await ctx.MulA(res, res);

  // Step 2: PPT — evaluate p_j(r) = c0 + c1*r + c2*r^2 in fixed-point (2^18)
  std::vector<uint64_t> c0_vec(total, 0);
  std::vector<uint64_t> c1_vec(total, 0);
  std::vector<uint64_t> c2_vec(total, 0);

  if (party == 1) {
    std::vector<std::array<uint64_t, 3>> fxp_coeffs(dnum);
    for (size_t j = 0; j < dnum; ++j) {
      auto c = GetPredPolyCoeffs((*ops)[j]);
      fxp_coeffs[j] = {Semi2kContext::ToFxp(c[0]), Semi2kContext::ToFxp(c[1]),
                       Semi2kContext::ToFxp(c[2])};
    }
    ParallelFor(n, [&](size_t i) {
      for (size_t j = 0; j < dnum; ++j) {
        size_t idx = i * dnum + j;
        c0_vec[idx] = fxp_coeffs[j][0];
        c1_vec[idx] = fxp_coeffs[j][1];
        c2_vec[idx] = fxp_coeffs[j][2];
      }
    });
  }

  auto term1 = co_await ctx.MulA(c1_vec, res);
  auto term2 = co_await ctx.MulA(c2_vec, res_sq);

  std::vector<std::vector<uint64_t>> ppts(dnum, std::vector<uint64_t>(n));
  ParallelFor(n, [&](size_t i) {
    for (size_t j = 0; j < dnum; ++j) {
      size_t idx = i * dnum + j;
      ppts[j][i] = c0_vec[idx] + term1[idx] + term2[idx];
    }
  });

  // Step 3: IM — combine ppts[0..dnum-1]
  std::vector<uint64_t> srres_exact;

  if (mode == S3RMode::Formula) {
    std::vector<uint64_t> srres = std::move(ppts[0]);
    for (size_t j = 1; j < dnum; ++j) {
      std::vector<uint64_t> sum_xy(n);
      ParallelFor(n, [&](size_t i) { sum_xy[i] = srres[i] + ppts[j][i]; });
      auto prod_xy = co_await ctx.MulFxp(srres, ppts[j]);

      std::vector<uint64_t> op0_vec(n, 0);
      std::vector<uint64_t> op1_vec(n, 0);
      if (party == 1) {
        auto cc = GetConnCoeffs((*conns)[j - 1]);
        std::fill(op0_vec.begin(), op0_vec.end(),
                  static_cast<uint64_t>(cc[0]));
        std::fill(op1_vec.begin(), op1_vec.end(),
                  static_cast<uint64_t>(cc[1]));
      }

      auto t0 = co_await ctx.MulA(op0_vec, sum_xy);
      auto t1 = co_await ctx.MulA(op1_vec, prod_xy);
      ParallelFor(n, [&](size_t i) { srres[i] = t0[i] + t1[i]; });
    }

    std::vector<uint64_t> half_vec(
        n, (party == 1) ? static_cast<uint64_t>(Semi2kContext::kFxpScale / 2)
                        : 0ULL);
    auto final_bits = co_await ctx.CompareGE64(srres, half_vec);
    srres_exact = co_await ctx.B2A(final_bits, n);
  } else {
    std::vector<uint64_t> sum(n, 0);
    ParallelFor(n, [&](size_t i) {
      uint64_t acc = 0;
      for (size_t j = 0; j < dnum; ++j) {
        acc += ppts[j][i];
      }
      sum[i] = acc;
    });

    int64_t thresh_fxp =
        static_cast<int64_t>(threshold) * Semi2kContext::kFxpScale -
        (Semi2kContext::kFxpScale / 2);
    std::vector<uint64_t> thresh_vec(
        n, (party == 1) ? static_cast<uint64_t>(thresh_fxp) : 0ULL);
    auto final_bits = co_await ctx.CompareGE64(sum, thresh_vec);
    srres_exact = co_await ctx.B2A(final_bits, n);
  }

  // Step 4: Share splitting
  std::vector<int64_t> r_local(n, 0);
  std::vector<uint64_t> diff_share(n);

  if (party == 1) {
    for (size_t i = 0; i < n; ++i) {
      r_local[i] = static_cast<int64_t>(ctx.prng().get<uint16_t>());
      diff_share[i] = srres_exact[i] - static_cast<uint64_t>(r_local[i]);
    }
  } else {
    diff_share = srres_exact;
  }

  auto sender_u64 = co_await ctx.RevealAToSender(diff_share);
  std::vector<int64_t> out(n);
  if (party == 0) {
    for (size_t i = 0; i < n; ++i) {
      out[i] = static_cast<int64_t>(sender_u64[i]);
    }
  } else {
    for (size_t i = 0; i < n; ++i) {
      out[i] = 1 - r_local[i];
    }
  }
  co_return out;
}

}  // namespace

coproto::task<std::vector<int64_t>> RunS3RSender(Semi2kContext& ctx,
                                                 const S3RSenderInput& input) {
  if (input.features.size() != input.n * input.dnum) {
    throw std::invalid_argument("RunS3RSender: features size != n * dnum");
  }
  co_return co_await RunS3RImpl(ctx, input.n, input.dnum, input.mode,
                                input.features, nullptr, nullptr, 0);
}

coproto::task<std::vector<int64_t>> RunS3RReceiver(
    Semi2kContext& ctx, const S3RReceiverInput& input) {
  if (input.predicates.size() != input.dnum || input.ops.size() != input.dnum) {
    throw std::invalid_argument("RunS3RReceiver: predicates/ops size != dnum");
  }
  if (input.mode == S3RMode::Formula && input.conns.size() + 1 != input.dnum) {
    throw std::invalid_argument("RunS3RReceiver: conns size != dnum - 1");
  }
  std::vector<int32_t> flat_preds(input.n * input.dnum);
  ParallelFor(input.n, [&](size_t i) {
    for (size_t j = 0; j < input.dnum; ++j) {
      flat_preds[i * input.dnum + j] = input.predicates[j];
    }
  });
  co_return co_await RunS3RImpl(ctx, input.n, input.dnum, input.mode,
                                std::move(flat_preds), &input.ops,
                                &input.conns, input.threshold);
}

std::vector<uint8_t> EvalS3RPlaintext(const S3RSenderInput& sender_in,
                                      const S3RReceiverInput& receiver_in) {
  size_t n = sender_in.n;
  size_t dnum = sender_in.dnum;
  std::vector<uint8_t> out(n, 0);

  auto eval_op = [](int32_t x, int32_t y, PredOp op) -> int {
    switch (op) {
      case PredOp::GT:
        return x > y ? 1 : 0;
      case PredOp::GE:
        return x >= y ? 1 : 0;
      case PredOp::LT:
        return x < y ? 1 : 0;
      case PredOp::LE:
        return x <= y ? 1 : 0;
      case PredOp::EQ:
        return x == y ? 1 : 0;
      case PredOp::ANY:
        return 1;
    }
    return 0;
  };

  for (size_t i = 0; i < n; ++i) {
    if (receiver_in.mode == S3RMode::Formula) {
      int acc = eval_op(sender_in.features[i * dnum + 0],
                        receiver_in.predicates[0], receiver_in.ops[0]);
      for (size_t j = 1; j < dnum; ++j) {
        int cur = eval_op(sender_in.features[i * dnum + j],
                          receiver_in.predicates[j], receiver_in.ops[j]);
        if (receiver_in.conns[j - 1] == ConnOp::AND) {
          acc = acc & cur;
        } else {
          acc = acc | cur;
        }
      }
      out[i] = static_cast<uint8_t>(acc);
    } else {
      int sum = 0;
      for (size_t j = 0; j < dnum; ++j) {
        sum += eval_op(sender_in.features[i * dnum + j],
                       receiver_in.predicates[j], receiver_in.ops[j]);
      }
      out[i] = (sum >= receiver_in.threshold) ? 1 : 0;
    }
  }
  return out;
}

std::string PredOpToString(PredOp op) {
  switch (op) {
    case PredOp::GT:
      return ">";
    case PredOp::GE:
      return ">=";
    case PredOp::LT:
      return "<";
    case PredOp::LE:
      return "<=";
    case PredOp::EQ:
      return "=";
    case PredOp::ANY:
      return "/";
  }
  return "?";
}

std::string ConnOpToString(ConnOp op) {
  switch (op) {
    case ConnOp::AND:
      return "AND";
    case ConnOp::OR:
      return "OR";
  }
  return "?";
}

}  // namespace pfrpsi
