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

#include "semi2k.h"

#include <coproto/Common/macoro.h>
#include <cryptoTools/Common/Aligned.h>
#include <macoro/when_all.h>
#include <omp.h>

#include <algorithm>
#include <array>
#include <cstring>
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
}  // namespace

Semi2kContext::Semi2kContext(int party, coproto::Socket& sock,
                             oc::block prng_seed, BeaverMode mode,
                             oc::block dealer_seed)
    : party_(party),
      sock_(sock),
      prng_(prng_seed),
      mode_(mode),
      dealer_prng_(dealer_seed) {
  if (party_ != 0 && party_ != 1) {
    throw std::invalid_argument("Semi2kContext: party must be 0 or 1");
  }
}

coproto::task<void> Semi2kContext::EnsureOtInit() {
  if (ot_initialized_) co_return;
  ot_sender_.init(2, true);
  ot_recver_.init(2, true);
  // Direction 0: P0 sender, P1 receiver
  if (party_ == 0) {
    co_await ot_sender_.genBaseOts(prng_, sock_);
  } else {
    co_await ot_recver_.genBaseOts(prng_, sock_);
  }
  co_await sock_.flush();
  // Direction 1: P1 sender, P0 receiver
  if (party_ == 1) {
    co_await ot_sender_.genBaseOts(prng_, sock_);
  } else {
    co_await ot_recver_.genBaseOts(prng_, sock_);
  }
  co_await sock_.flush();
  ot_initialized_ = true;
}

coproto::task<std::vector<uint64_t>> Semi2kContext::ExchangeU64(
    const std::vector<uint64_t>& send_buf) {
  std::vector<uint64_t> recv_buf(send_buf.size());
  if (send_buf.empty()) co_return recv_buf;
  auto owned = send_buf;
  co_await macoro::when_all_ready(sock_.send(std::move(owned)),
                                  sock_.recv(recv_buf));
  co_await sock_.flush();
  co_return recv_buf;
}

coproto::task<void> Semi2kContext::SendU64(const std::vector<uint64_t>& buf) {
  if (buf.empty()) co_return;
  auto owned = buf;
  co_await sock_.send(std::move(owned));
  co_await sock_.flush();
}

coproto::task<std::vector<uint64_t>> Semi2kContext::RecvU64(size_t count) {
  std::vector<uint64_t> buf(count);
  if (count == 0) co_return buf;
  co_await sock_.recv(buf);
  co_return buf;
}

coproto::task<std::vector<uint64_t>> Semi2kContext::RevealA(
    const std::vector<uint64_t>& share) {
  auto peer = co_await ExchangeU64(share);
  std::vector<uint64_t> out(share.size());
  ParallelFor(share.size(), [&](size_t i) { out[i] = share[i] + peer[i]; });
  co_return out;
}

coproto::task<std::vector<uint64_t>> Semi2kContext::RevealAToSender(
    const std::vector<uint64_t>& share) {
  if (party_ == 1) {
    co_await SendU64(share);
    co_return std::vector<uint64_t>{};
  } else {
    auto peer = co_await RecvU64(share.size());
    std::vector<uint64_t> out(share.size());
    ParallelFor(share.size(), [&](size_t i) { out[i] = share[i] + peer[i]; });
    co_return out;
  }
}

coproto::task<Semi2kContext::BoolTriples> Semi2kContext::GenBoolTriples(
    size_t num_words) {
  BoolTriples t;
  t.a.resize(num_words, 0);
  t.b.resize(num_words, 0);
  t.c.resize(num_words, 0);
  if (num_words == 0) co_return t;

  if (mode_ == BeaverMode::TrustedDealer) {
    for (size_t i = 0; i < num_words; ++i) {
      uint64_t a0 = dealer_prng_.get<uint64_t>();
      uint64_t a1 = dealer_prng_.get<uint64_t>();
      uint64_t b0 = dealer_prng_.get<uint64_t>();
      uint64_t b1 = dealer_prng_.get<uint64_t>();
      uint64_t c0 = dealer_prng_.get<uint64_t>();
      uint64_t c1 = ((a0 ^ a1) & (b0 ^ b1)) ^ c0;
      if (party_ == 0) {
        t.a[i] = a0;
        t.b[i] = b0;
        t.c[i] = c0;
      } else {
        t.a[i] = a1;
        t.b[i] = b1;
        t.c[i] = c1;
      }
    }
    co_return t;
  }

  co_await EnsureOtInit();
  constexpr size_t kChunkWords = 1 << 12;  // 262,144 OTs per chunk
  for (size_t word_off = 0; word_off < num_words; word_off += kChunkWords) {
    size_t cur_words = std::min(kChunkWords, num_words - word_off);
    size_t ot_count = cur_words * 64;

    std::vector<uint64_t> u_share(cur_words, 0);
    std::vector<uint64_t> v_share(cur_words, 0);

    // Direction 0: P0 sends, P1 receives
    if (party_ == 0) {
      oc::AlignedVector<std::array<oc::block, 2>> msgs(ot_count);
      co_await ot_sender_.send(msgs, prng_, sock_);
      co_await sock_.flush();
      for (size_t w = 0; w < cur_words; ++w) {
        uint64_t a0 = 0, u0 = 0;
        for (size_t bit = 0; bit < 64; ++bit) {
          size_t idx = w * 64 + bit;
          uint64_t s0 = msgs[idx][0].get<uint64_t>(0) & 1ULL;
          uint64_t s1 = msgs[idx][1].get<uint64_t>(0) & 1ULL;
          a0 |= (s0 ^ s1) << bit;
          u0 |= s0 << bit;
        }
        t.a[word_off + w] = a0;
        u_share[w] = u0;
      }
    } else {
      oc::BitVector choices(ot_count);
      choices.randomize(prng_);
      oc::AlignedVector<oc::block> msgs(ot_count);
      co_await ot_recver_.receive(choices, msgs, prng_, sock_);
      co_await sock_.flush();
      for (size_t w = 0; w < cur_words; ++w) {
        uint64_t b1 = 0, u1 = 0;
        for (size_t bit = 0; bit < 64; ++bit) {
          size_t idx = w * 64 + bit;
          uint64_t cbit = choices[idx] ? 1ULL : 0ULL;
          uint64_t r = msgs[idx].get<uint64_t>(0) & 1ULL;
          b1 |= cbit << bit;
          u1 |= r << bit;
        }
        t.b[word_off + w] = b1;
        u_share[w] = u1;
      }
    }

    // Direction 1: P1 sends, P0 receives
    if (party_ == 1) {
      oc::AlignedVector<std::array<oc::block, 2>> msgs(ot_count);
      co_await ot_sender_.send(msgs, prng_, sock_);
      co_await sock_.flush();
      for (size_t w = 0; w < cur_words; ++w) {
        uint64_t a1 = 0, v1 = 0;
        for (size_t bit = 0; bit < 64; ++bit) {
          size_t idx = w * 64 + bit;
          uint64_t s0 = msgs[idx][0].get<uint64_t>(0) & 1ULL;
          uint64_t s1 = msgs[idx][1].get<uint64_t>(0) & 1ULL;
          a1 |= (s0 ^ s1) << bit;
          v1 |= s0 << bit;
        }
        t.a[word_off + w] = a1;
        v_share[w] = v1;
      }
    } else {
      oc::BitVector choices(ot_count);
      choices.randomize(prng_);
      oc::AlignedVector<oc::block> msgs(ot_count);
      co_await ot_recver_.receive(choices, msgs, prng_, sock_);
      co_await sock_.flush();
      for (size_t w = 0; w < cur_words; ++w) {
        uint64_t b0 = 0, v0 = 0;
        for (size_t bit = 0; bit < 64; ++bit) {
          size_t idx = w * 64 + bit;
          uint64_t cbit = choices[idx] ? 1ULL : 0ULL;
          uint64_t r = msgs[idx].get<uint64_t>(0) & 1ULL;
          b0 |= cbit << bit;
          v0 |= r << bit;
        }
        t.b[word_off + w] = b0;
        v_share[w] = v0;
      }
    }

    for (size_t w = 0; w < cur_words; ++w) {
      t.c[word_off + w] =
          (t.a[word_off + w] & t.b[word_off + w]) ^ u_share[w] ^ v_share[w];
    }
  }

  co_return t;
}

coproto::task<Semi2kContext::ArithTriples> Semi2kContext::GenArithTriples(
    size_t count) {
  ArithTriples t;
  t.a.resize(count, 0);
  t.b.resize(count, 0);
  t.c.resize(count, 0);
  if (count == 0) co_return t;

  if (mode_ == BeaverMode::TrustedDealer) {
    for (size_t i = 0; i < count; ++i) {
      uint64_t a0 = dealer_prng_.get<uint64_t>();
      uint64_t a1 = dealer_prng_.get<uint64_t>();
      uint64_t b0 = dealer_prng_.get<uint64_t>();
      uint64_t b1 = dealer_prng_.get<uint64_t>();
      uint64_t c0 = dealer_prng_.get<uint64_t>();
      uint64_t c1 = (a0 + a1) * (b0 + b1) - c0;
      if (party_ == 0) {
        t.a[i] = a0;
        t.b[i] = b0;
        t.c[i] = c0;
      } else {
        t.a[i] = a1;
        t.b[i] = b1;
        t.c[i] = c1;
      }
    }
    co_return t;
  }

  co_await EnsureOtInit();
  constexpr size_t kChunkElems = 4096;  // 262,144 OTs per chunk
  for (size_t off = 0; off < count; off += kChunkElems) {
    size_t cur = std::min(kChunkElems, count - off);
    size_t ot_count = cur * 64;

    std::vector<uint64_t> u_share(cur, 0);
    std::vector<uint64_t> v_share(cur, 0);

    // Direction 0: P0 has a0, P1 gets random b1; u0 + u1 = a0 * b1
    if (party_ == 0) {
      oc::AlignedVector<std::array<oc::block, 2>> msgs(ot_count);
      co_await ot_sender_.send(msgs, prng_, sock_);
      co_await sock_.flush();

      std::vector<uint64_t> corr(ot_count);
      for (size_t i = 0; i < cur; ++i) {
        uint64_t a0 = prng_.get<uint64_t>();
        t.a[off + i] = a0;
        uint64_t u0 = 0;
        for (size_t j = 0; j < 64; ++j) {
          size_t idx = i * 64 + j;
          uint64_t h0 = msgs[idx][0].get<uint64_t>(0);
          uint64_t h1 = msgs[idx][1].get<uint64_t>(0);
          corr[idx] = h0 - h1 + a0;
          u0 += (-h0) << j;
        }
        u_share[i] = u0;
      }
      co_await SendU64(corr);
    } else {
      oc::BitVector choices(ot_count);
      choices.randomize(prng_);
      oc::AlignedVector<oc::block> msgs(ot_count);
      co_await ot_recver_.receive(choices, msgs, prng_, sock_);
      co_await sock_.flush();
      auto corr = co_await RecvU64(ot_count);
      for (size_t i = 0; i < cur; ++i) {
        uint64_t b1 = 0;
        uint64_t u1 = 0;
        for (size_t j = 0; j < 64; ++j) {
          size_t idx = i * 64 + j;
          uint64_t r = choices[idx] ? 1ULL : 0ULL;
          b1 |= r << j;
          uint64_t mr = msgs[idx].get<uint64_t>(0);
          uint64_t q = mr + (r ? corr[idx] : 0ULL);
          u1 += q << j;
        }
        t.b[off + i] = b1;
        u_share[i] = u1;
      }
    }

    // Direction 1: P1 has a1, P0 gets random b0; v0 + v1 = a1 * b0
    if (party_ == 1) {
      oc::AlignedVector<std::array<oc::block, 2>> msgs(ot_count);
      co_await ot_sender_.send(msgs, prng_, sock_);
      co_await sock_.flush();

      std::vector<uint64_t> corr(ot_count);
      for (size_t i = 0; i < cur; ++i) {
        uint64_t a1 = prng_.get<uint64_t>();
        t.a[off + i] = a1;
        uint64_t v1 = 0;
        for (size_t j = 0; j < 64; ++j) {
          size_t idx = i * 64 + j;
          uint64_t h0 = msgs[idx][0].get<uint64_t>(0);
          uint64_t h1 = msgs[idx][1].get<uint64_t>(0);
          corr[idx] = h0 - h1 + a1;
          v1 += (-h0) << j;
        }
        v_share[i] = v1;
      }
      co_await SendU64(corr);
    } else {
      oc::BitVector choices(ot_count);
      choices.randomize(prng_);
      oc::AlignedVector<oc::block> msgs(ot_count);
      co_await ot_recver_.receive(choices, msgs, prng_, sock_);
      co_await sock_.flush();
      auto corr = co_await RecvU64(ot_count);
      for (size_t i = 0; i < cur; ++i) {
        uint64_t b0 = 0;
        uint64_t v0 = 0;
        for (size_t j = 0; j < 64; ++j) {
          size_t idx = i * 64 + j;
          uint64_t r = choices[idx] ? 1ULL : 0ULL;
          b0 |= r << j;
          uint64_t mr = msgs[idx].get<uint64_t>(0);
          uint64_t q = mr + (r ? corr[idx] : 0ULL);
          v0 += q << j;
        }
        t.b[off + i] = b0;
        v_share[i] = v0;
      }
    }

    for (size_t i = 0; i < cur; ++i) {
      t.c[off + i] = t.a[off + i] * t.b[off + i] + u_share[i] + v_share[i];
    }
  }

  co_return t;
}

coproto::task<std::vector<uint64_t>> Semi2kContext::BoolAnd(
    const std::vector<uint64_t>& x, const std::vector<uint64_t>& y) {
  size_t n = x.size();
  if (n != y.size()) {
    throw std::invalid_argument("BoolAnd: mismatched vector sizes");
  }
  if (n == 0) co_return std::vector<uint64_t>{};

  auto triples = co_await GenBoolTriples(n);
  std::vector<uint64_t> send_de(2 * n);
  ParallelFor(n, [&](size_t i) {
    send_de[i] = x[i] ^ triples.a[i];
    send_de[n + i] = y[i] ^ triples.b[i];
  });

  auto peer_de = co_await ExchangeU64(send_de);
  std::vector<uint64_t> z(n);
  ParallelFor(n, [&](size_t i) {
    uint64_t d = send_de[i] ^ peer_de[i];
    uint64_t e = send_de[n + i] ^ peer_de[n + i];
    uint64_t zi = triples.c[i] ^ (d & triples.b[i]) ^ (e & triples.a[i]);
    if (party_ == 1) {
      zi ^= (d & e);
    }
    z[i] = zi;
  });
  co_return z;
}

coproto::task<std::vector<uint64_t>> Semi2kContext::PrefixCarryOut(
    const std::vector<std::vector<uint64_t>>& a_planes,
    const std::vector<std::vector<uint64_t>>& b_planes,
    const std::vector<std::vector<uint64_t>>* eq_planes,
    std::vector<uint64_t>* eq_out) {
  size_t W = a_planes.size();
  size_t num_words = a_planes[0].size();

  std::vector<uint64_t> lhs(W * num_words);
  std::vector<uint64_t> rhs(W * num_words);
  for (size_t b = 0; b < W; ++b) {
    std::memcpy(lhs.data() + b * num_words, a_planes[b].data(),
                num_words * sizeof(uint64_t));
    std::memcpy(rhs.data() + b * num_words, b_planes[b].data(),
                num_words * sizeof(uint64_t));
  }
  auto g_flat = co_await BoolAnd(lhs, rhs);

  std::vector<std::vector<uint64_t>> g(W, std::vector<uint64_t>(num_words));
  std::vector<std::vector<uint64_t>> p(W, std::vector<uint64_t>(num_words));
  for (size_t b = 0; b < W; ++b) {
    std::memcpy(g[b].data(), g_flat.data() + b * num_words,
                num_words * sizeof(uint64_t));
    for (size_t w = 0; w < num_words; ++w) {
      p[b][w] = a_planes[b][w] ^ b_planes[b][w];
    }
  }

  std::vector<std::vector<uint64_t>> e;
  if (eq_planes != nullptr) {
    e = *eq_planes;
  }

  while (g.size() > 1) {
    size_t cur = g.size();
    size_t pairs = cur / 2;
    bool has_odd = (cur % 2) == 1;
    size_t next_len = pairs + (has_odd ? 1 : 0);

    size_t pg_terms = pairs;
    size_t pp_terms = (pairs > 0) ? (pairs - 1) : 0;
    size_t eq_terms = (eq_planes != nullptr) ? pairs : 0;
    size_t total_terms = pg_terms + pp_terms + eq_terms;

    std::vector<uint64_t> and_l(total_terms * num_words);
    std::vector<uint64_t> and_r(total_terms * num_words);

    size_t slot = 0;
    for (size_t j = 0; j < pairs; ++j) {
      std::memcpy(and_l.data() + slot * num_words, p[2 * j + 1].data(),
                  num_words * sizeof(uint64_t));
      std::memcpy(and_r.data() + slot * num_words, g[2 * j].data(),
                  num_words * sizeof(uint64_t));
      ++slot;
    }
    for (size_t j = 1; j < pairs; ++j) {
      std::memcpy(and_l.data() + slot * num_words, p[2 * j + 1].data(),
                  num_words * sizeof(uint64_t));
      std::memcpy(and_r.data() + slot * num_words, p[2 * j].data(),
                  num_words * sizeof(uint64_t));
      ++slot;
    }
    if (eq_planes != nullptr) {
      for (size_t j = 0; j < pairs; ++j) {
        std::memcpy(and_l.data() + slot * num_words, e[2 * j].data(),
                    num_words * sizeof(uint64_t));
        std::memcpy(and_r.data() + slot * num_words, e[2 * j + 1].data(),
                    num_words * sizeof(uint64_t));
        ++slot;
      }
    }

    auto and_out = co_await BoolAnd(and_l, and_r);

    std::vector<std::vector<uint64_t>> next_g(
        next_len, std::vector<uint64_t>(num_words));
    std::vector<std::vector<uint64_t>> next_p(
        next_len, std::vector<uint64_t>(num_words));
    std::vector<std::vector<uint64_t>> next_e;
    if (eq_planes != nullptr) {
      next_e.assign(next_len, std::vector<uint64_t>(num_words));
    }

    slot = 0;
    for (size_t j = 0; j < pairs; ++j) {
      const uint64_t* pg = and_out.data() + slot * num_words;
      for (size_t w = 0; w < num_words; ++w) {
        next_g[j][w] = g[2 * j + 1][w] ^ pg[w];
      }
      ++slot;
    }
    for (size_t j = 1; j < pairs; ++j) {
      std::memcpy(next_p[j].data(), and_out.data() + slot * num_words,
                  num_words * sizeof(uint64_t));
      ++slot;
    }
    if (eq_planes != nullptr) {
      for (size_t j = 0; j < pairs; ++j) {
        std::memcpy(next_e[j].data(), and_out.data() + slot * num_words,
                    num_words * sizeof(uint64_t));
        ++slot;
      }
    }

    if (has_odd) {
      next_g[pairs] = std::move(g[cur - 1]);
      next_p[pairs] = std::move(p[cur - 1]);
      if (eq_planes != nullptr) {
        next_e[pairs] = std::move(e[cur - 1]);
      }
    }

    g = std::move(next_g);
    p = std::move(next_p);
    if (eq_planes != nullptr) {
      e = std::move(next_e);
    }
  }

  if (eq_planes != nullptr && eq_out != nullptr) {
    *eq_out = std::move(e[0]);
  }
  co_return g[0];
}

coproto::task<void> Semi2kContext::Compare32(
    const std::vector<int32_t>& local_vals, size_t n,
    std::vector<uint64_t>& gt_bits, std::vector<uint64_t>& lt_bits) {
  size_t num_words = (n + 63) / 64;
  std::vector<std::vector<uint64_t>> a_planes(
      32, std::vector<uint64_t>(num_words, 0));
  std::vector<std::vector<uint64_t>> b_planes(
      32, std::vector<uint64_t>(num_words, 0));
  std::vector<std::vector<uint64_t>> eq_planes(
      32, std::vector<uint64_t>(num_words, 0));

  if (party_ == 0) {
    ParallelFor(num_words, [&](size_t w) {
      size_t base = w * 64;
      size_t lim = std::min<size_t>(64, n - base);
      for (size_t bit = 0; bit < 32; ++bit) {
        uint64_t aw = 0;
        for (size_t k = 0; k < lim; ++k) {
          uint32_t ux =
              static_cast<uint32_t>(local_vals[base + k]) ^ 0x80000000u;
          aw |= static_cast<uint64_t>((ux >> bit) & 1u) << k;
        }
        a_planes[bit][w] = aw;
        eq_planes[bit][w] = aw;
      }
    });
  } else {
    ParallelFor(num_words, [&](size_t w) {
      size_t base = w * 64;
      size_t lim = std::min<size_t>(64, n - base);
      for (size_t bit = 0; bit < 32; ++bit) {
        uint64_t bw = 0;
        for (size_t k = 0; k < lim; ++k) {
          uint32_t uy =
              static_cast<uint32_t>(local_vals[base + k]) ^ 0x80000000u;
          uint32_t not_uy = ~uy;
          bw |= static_cast<uint64_t>((not_uy >> bit) & 1u) << k;
        }
        b_planes[bit][w] = bw;
        eq_planes[bit][w] = bw;
      }
    });
  }

  std::vector<uint64_t> eq_bits;
  gt_bits = co_await PrefixCarryOut(a_planes, b_planes, &eq_planes, &eq_bits);

  lt_bits.resize(num_words);
  uint64_t flip = (party_ == 1) ? ~0ULL : 0ULL;
  for (size_t w = 0; w < num_words; ++w) {
    lt_bits[w] = gt_bits[w] ^ eq_bits[w] ^ flip;
  }
}

coproto::task<std::vector<uint64_t>> Semi2kContext::MulA(
    const std::vector<uint64_t>& x, const std::vector<uint64_t>& y) {
  size_t n = x.size();
  if (n != y.size()) {
    throw std::invalid_argument("MulA: mismatched vector sizes");
  }
  if (n == 0) co_return std::vector<uint64_t>{};

  auto triples = co_await GenArithTriples(n);
  std::vector<uint64_t> send_de(2 * n);
  ParallelFor(n, [&](size_t i) {
    send_de[i] = x[i] - triples.a[i];
    send_de[n + i] = y[i] - triples.b[i];
  });

  auto peer_de = co_await ExchangeU64(send_de);
  std::vector<uint64_t> z(n);
  ParallelFor(n, [&](size_t i) {
    uint64_t d = send_de[i] + peer_de[i];
    uint64_t e = send_de[n + i] + peer_de[n + i];
    uint64_t zi = triples.c[i] + d * triples.b[i] + e * triples.a[i];
    if (party_ == 1) {
      zi += d * e;
    }
    z[i] = zi;
  });
  co_return z;
}

std::vector<uint64_t> Semi2kContext::TruncA(const std::vector<uint64_t>& x,
                                            int shift) const {
  std::vector<uint64_t> out(x.size());
#pragma omp parallel for schedule(static) if (x.size() >= 4096)
  for (size_t i = 0; i < x.size(); ++i) {
    if (party_ == 0) {
      out[i] = static_cast<uint64_t>(static_cast<int64_t>(x[i]) >> shift);
    } else {
      int64_t neg = -static_cast<int64_t>(x[i]);
      out[i] = static_cast<uint64_t>(-(neg >> shift));
    }
  }
  return out;
}

coproto::task<std::vector<uint64_t>> Semi2kContext::MulFxp(
    const std::vector<uint64_t>& x, const std::vector<uint64_t>& y) {
  auto prod = co_await MulA(x, y);
  co_return TruncA(prod, kFxpBits);
}

coproto::task<std::vector<uint64_t>> Semi2kContext::B2A(
    const std::vector<uint64_t>& bits, size_t n) {
  std::vector<uint64_t> b0_share(n, 0);
  std::vector<uint64_t> b1_share(n, 0);
  ParallelFor(n, [&](size_t i) {
    uint64_t bit = (bits[i / 64] >> (i % 64)) & 1ULL;
    if (party_ == 0) {
      b0_share[i] = bit;
    } else {
      b1_share[i] = bit;
    }
  });

  auto prod = co_await MulA(b0_share, b1_share);
  std::vector<uint64_t> out(n);
  ParallelFor(n, [&](size_t i) {
    uint64_t own = (party_ == 0) ? b0_share[i] : b1_share[i];
    out[i] = own - 2ULL * prod[i];
  });
  co_return out;
}

coproto::task<std::vector<uint64_t>> Semi2kContext::CompareGE64(
    const std::vector<uint64_t>& x, const std::vector<uint64_t>& y) {
  size_t n = x.size();
  size_t num_words = (n + 63) / 64;

  std::vector<uint64_t> d(n);
  for (size_t i = 0; i < n; ++i) {
    d[i] = x[i] - y[i];
  }

  std::vector<std::vector<uint64_t>> a_planes(
      63, std::vector<uint64_t>(num_words, 0));
  std::vector<std::vector<uint64_t>> b_planes(
      63, std::vector<uint64_t>(num_words, 0));
  std::vector<uint64_t> msb_own(num_words, 0);

  ParallelFor(num_words, [&](size_t w) {
    size_t base = w * 64;
    size_t lim = std::min<size_t>(64, n - base);
    uint64_t mw = 0;
    for (size_t k = 0; k < lim; ++k) {
      mw |= ((d[base + k] >> 63) & 1ULL) << k;
    }
    msb_own[w] = mw;

    auto& target_planes = (party_ == 0) ? a_planes : b_planes;
    for (size_t bit = 0; bit < 63; ++bit) {
      uint64_t pw = 0;
      for (size_t k = 0; k < lim; ++k) {
        pw |= ((d[base + k] >> bit) & 1ULL) << k;
      }
      target_planes[bit][w] = pw;
    }
  });

  auto carry63 = co_await PrefixCarryOut(a_planes, b_planes, nullptr, nullptr);
  std::vector<uint64_t> ge_bits(num_words);
  uint64_t flip = (party_ == 1) ? ~0ULL : 0ULL;
  for (size_t w = 0; w < num_words; ++w) {
    ge_bits[w] = msb_own[w] ^ carry63[w] ^ flip;
  }
  co_return ge_bits;
}

}  // namespace pfrpsi
