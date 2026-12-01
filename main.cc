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

#include <coproto/Socket/LocalAsyncSock.h>
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <cryptoTools/Crypto/RandomOracle.h>
#include <macoro/sync_wait.h>
#include <macoro/when_all.h>
#include <omp.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include "cuckoohash.h"
#include "ecdhpfrpsi.h"
#include "s3r.h"
#include "semi2k.h"
#include "volepfrpsi.h"

using namespace pfrpsi;

namespace {

struct Config {
  size_t n = 1ULL << 12;
  size_t dnum = 5;
  S3RMode mode = S3RMode::Formula;
  int32_t threshold = 2;
  BeaverMode beaver = BeaverMode::OT;
  std::string protocol = "all";  // all | s3r | vole | ecdh
  size_t threads = 8;
  bool verify = true;
};

void PrintUsage(const char* prog) {
  std::cout
      << "Usage: " << prog << " [options]\n"
      << "  --n <size>                   Set size (default: 4096)\n"
      << "  --logn <k>                   Set size 2^k (e.g. --logn 20)\n"
      << "  --dnum <d>                   Number of features per item (default: 5)\n"
      << "  --mode <formula|threshold>   S3R mode (default: formula)\n"
      << "  --threshold <t>              Threshold t for S3R_t (default: 2)\n"
      << "  --beaver <ot|trusted>        Semi2k Beaver triple mode (default: ot)\n"
      << "  --protocol <all|s3r|vole|ecdh>  Protocol to run (default: all)\n"
      << "  --threads <t>                Number of threads (default: 8)\n"
      << "  --no-verify                  Skip plaintext verification\n"
      << "  --help                       Show this help message\n";
}

Config ParseArgs(int argc, char** argv) {
  Config cfg;
  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--n" && i + 1 < argc) {
      cfg.n = std::stoull(argv[++i]);
    } else if (arg == "--logn" && i + 1 < argc) {
      cfg.n = 1ULL << std::stoull(argv[++i]);
    } else if (arg == "--dnum" && i + 1 < argc) {
      cfg.dnum = std::stoull(argv[++i]);
    } else if (arg == "--mode" && i + 1 < argc) {
      std::string m = argv[++i];
      if (m == "formula") {
        cfg.mode = S3RMode::Formula;
      } else if (m == "threshold") {
        cfg.mode = S3RMode::Threshold;
      } else {
        throw std::invalid_argument("Unknown --mode: " + m);
      }
    } else if (arg == "--threshold" && i + 1 < argc) {
      cfg.threshold = std::stoi(argv[++i]);
    } else if (arg == "--beaver" && i + 1 < argc) {
      std::string b = argv[++i];
      if (b == "ot") {
        cfg.beaver = BeaverMode::OT;
      } else if (b == "trusted") {
        cfg.beaver = BeaverMode::TrustedDealer;
      } else {
        throw std::invalid_argument("Unknown --beaver: " + b);
      }
    } else if (arg == "--protocol" && i + 1 < argc) {
      cfg.protocol = argv[++i];
    } else if (arg == "--threads" && i + 1 < argc) {
      cfg.threads = std::stoull(argv[++i]);
    } else if (arg == "--no-verify") {
      cfg.verify = false;
    } else if (arg == "--help" || arg == "-h") {
      PrintUsage(argv[0]);
      std::exit(0);
    } else {
      throw std::invalid_argument("Unknown argument: " + arg);
    }
  }
  return cfg;
}

double BytesToMB(size_t bytes) {
  return static_cast<double>(bytes) / (1024.0 * 1024.0);
}

void PrintCommStats(const std::string& label, coproto::Socket& sender_sock,
                    coproto::Socket& receiver_sock, double seconds) {
  double s_sent = BytesToMB(sender_sock.bytesSent());
  double s_recv = BytesToMB(sender_sock.bytesReceived());
  double r_sent = BytesToMB(receiver_sock.bytesSent());
  double r_recv = BytesToMB(receiver_sock.bytesReceived());
  std::cout << std::fixed << std::setprecision(4);
  std::cout << "[" << label << "] Execution time: " << seconds << " s\n";
  std::cout << "[" << label << "] Sender sent: " << s_sent
            << " MB, received: " << s_recv << " MB\n";
  std::cout << "[" << label << "] Receiver sent: " << r_sent
            << " MB, received: " << r_recv << " MB\n";
  std::cout << "[" << label
            << "] Total Communication: " << (r_sent + r_recv) << " MB\n";
}

std::vector<oc::block> CreateRangeItems(size_t begin, size_t size) {
  std::vector<oc::block> ret(size);
#pragma omp parallel for schedule(static) if (size >= 4096)
  for (size_t i = 0; i < size; ++i) {
    oc::RandomOracle ro(16);
    std::string s = std::to_string(begin + i);
    ro.Update(s.data(), s.size());
    ro.Final(ret[i]);
  }
  return ret;
}

void BuildRandomS3RInputs(size_t n, size_t dnum, S3RMode mode,
                          int32_t threshold, uint64_t seed,
                          S3RSenderInput& sender_in,
                          S3RReceiverInput& receiver_in) {
  std::mt19937 rng(static_cast<uint32_t>(seed));
  std::uniform_int_distribution<int32_t> val_dist(-100000, 100000);
  const std::vector<PredOp> all_ops = {PredOp::GT, PredOp::GE, PredOp::LT,
                                       PredOp::LE, PredOp::EQ, PredOp::ANY};
  std::uniform_int_distribution<size_t> op_dist(0, all_ops.size() - 1);
  std::uniform_int_distribution<int> conn_dist(0, 1);

  sender_in.n = n;
  sender_in.dnum = dnum;
  sender_in.mode = mode;
  sender_in.features.resize(n * dnum);
  for (size_t i = 0; i < n * dnum; ++i) {
    sender_in.features[i] = val_dist(rng);
  }

  receiver_in.n = n;
  receiver_in.dnum = dnum;
  receiver_in.mode = mode;
  receiver_in.threshold = threshold;
  receiver_in.predicates.resize(dnum);
  receiver_in.ops.resize(dnum);
  for (size_t j = 0; j < dnum; ++j) {
    receiver_in.predicates[j] = val_dist(rng);
    receiver_in.ops[j] = all_ops[op_dist(rng)];
  }
  if (mode == S3RMode::Formula) {
    receiver_in.conns.resize(dnum - 1);
    for (size_t j = 0; j + 1 < dnum; ++j) {
      receiver_in.conns[j] = (conn_dist(rng) == 0) ? ConnOp::AND : ConnOp::OR;
    }
  }
}

void RunS3RPair(const S3RSenderInput& sender_in,
                const S3RReceiverInput& receiver_in, BeaverMode beaver,
                std::vector<int64_t>& sendershares,
                std::vector<int64_t>& receivershares, bool verify,
                const std::string& label) {
  auto socks = coproto::LocalAsyncSocket::makePair();
  Semi2kContext sender_ctx(0, socks[0], oc::block(11, 22), beaver);
  Semi2kContext receiver_ctx(1, socks[1], oc::block(33, 44), beaver);

  auto t0 = std::chrono::high_resolution_clock::now();
  auto [r_sender, r_receiver] = coproto::sync_wait(macoro::when_all_ready(
      RunS3RSender(sender_ctx, sender_in),
      RunS3RReceiver(receiver_ctx, receiver_in)));
  sendershares = std::move(r_sender.result());
  receivershares = std::move(r_receiver.result());
  auto t1 = std::chrono::high_resolution_clock::now();

  PrintCommStats(label, socks[0], socks[1],
                 std::chrono::duration<double>(t1 - t0).count());

  if (verify) {
    auto expected = EvalS3RPlaintext(sender_in, receiver_in);
    size_t sat_count = 0;
    size_t mismatches = 0;
    for (size_t i = 0; i < sender_in.n; ++i) {
      bool eq = (sendershares[i] == receivershares[i]);
      bool exp = (expected[i] != 0);
      if (exp) ++sat_count;
      if (eq != exp) ++mismatches;
    }
    std::cout << "[" << label << "] Verified: " << (sender_in.n - mismatches)
              << "/" << sender_in.n << " exact matches (satisfied=" << sat_count
              << ")\n";
    if (mismatches != 0) {
      throw std::runtime_error(label + " verification failed with " +
                               std::to_string(mismatches) + " mismatches!");
    }
  }
}

void RunVolePfrPSI(const Config& cfg) {
  std::cout << "\n=== OPRF/VOLE-based P^2FRPSI (n=" << cfg.n
            << ", d=" << cfg.dnum << ") ===\n";

  // 1. Run Semi2k S3R / S3R_t to produce predicate secret shares
  S3RSenderInput s3r_sender_in;
  S3RReceiverInput s3r_receiver_in;
  BuildRandomS3RInputs(cfg.n, cfg.dnum, cfg.mode, cfg.threshold, 2024,
                       s3r_sender_in, s3r_receiver_in);

  std::vector<int64_t> sendershares, receivershares;
  RunS3RPair(s3r_sender_in, s3r_receiver_in, cfg.beaver, sendershares,
             receivershares, cfg.verify, "Semi2k-S3R (VOLE)");

  // 2. Offline GF(2^128) correlation: C1[i] ^ C2[i] = A[i] * B[i]
  oc::PRNG prng(oc::block(12345, 67890));
  std::vector<oc::block> A(cfg.n), B(cfg.n), C1(cfg.n), C2(cfg.n);
  prng.get(A.data(), A.size());
  prng.get(B.data(), B.size());
  prng.get(C1.data(), C1.size());
#pragma omp parallel for schedule(static) if (cfg.n >= 4096)
  for (size_t i = 0; i < cfg.n; ++i) {
    if (B[i] == oc::ZeroBlock) B[i] = oc::OneBlock;
    C2[i] = C1[i] ^ A[i].gf128Mul(B[i]);
  }

  // 3. Generate sets (overlap on first n/2 items, disjoint on second n/2 items)
  size_t overlap = cfg.n / 2;
  auto items_a = CreateRangeItems(0, cfg.n);
  auto items_b = CreateRangeItems(0, overlap);
  auto extra_b = CreateRangeItems(cfg.n + 100, cfg.n - overlap);
  items_b.insert(items_b.end(), extra_b.begin(), extra_b.end());

  // 4. Run VOLE-PFRPSI via libOTe / coproto coroutine architecture
  auto socks = coproto::LocalAsyncSocket::makePair();
  oc::PRNG sender_prng(oc::block(101, 202));
  oc::PRNG receiver_prng(oc::block(303, 404));
  std::vector<int32_t> psi_result;

  auto t0 = std::chrono::high_resolution_clock::now();
  auto [r_s, r_r] = coproto::sync_wait(macoro::when_all_ready(
      VOLEPFRPSI::PRFPSISend(socks[0], items_a, B, C2, sendershares,
                             sender_prng, cfg.threads),
      VOLEPFRPSI::PRFPSIRecv(socks[1], items_b, A, C1, receivershares,
                             psi_result, receiver_prng, cfg.threads)));
  r_s.result();
  r_r.result();
  auto t1 = std::chrono::high_resolution_clock::now();

  std::sort(psi_result.begin(), psi_result.end());
  PrintCommStats("VOLE-PFRPSI", socks[0], socks[1],
                 std::chrono::duration<double>(t1 - t0).count());

  if (cfg.verify) {
    auto expected_pred = EvalS3RPlaintext(s3r_sender_in, s3r_receiver_in);
    std::vector<int32_t> expected_idx;
    for (size_t i = 0; i < overlap; ++i) {
      if (expected_pred[i] != 0) {
        expected_idx.push_back(static_cast<int32_t>(i));
      }
    }
    if (psi_result != expected_idx) {
      throw std::runtime_error(
          "VOLE-PFRPSI verification failed! got=" +
          std::to_string(psi_result.size()) +
          ", expected=" + std::to_string(expected_idx.size()));
    }
    std::cout << "[VOLE-PFRPSI] Verified intersection size = "
              << psi_result.size() << " (100% exact match)\n";
  }
}

void RunEcdhPfrPSI(const Config& cfg) {
  std::cout << "\n=== DH-based P^2FRPSI (n=" << cfg.n << ", d=" << cfg.dnum
            << ") ===\n";

  // 1. Generate sets (overlap on first n/2 items)
  size_t overlap = cfg.n / 2;
  auto sender_items = CreateRangeItems(0, cfg.n);
  auto receiver_items = CreateRangeItems(0, overlap);
  auto extra_r = CreateRangeItems(cfg.n + 100, cfg.n - overlap);
  receiver_items.insert(receiver_items.end(), extra_r.begin(), extra_r.end());

  // 2. Sender inserts items into CuckooHash table of size cuckoolen_
  oc::PRNG cuckoo_prng(oc::block(555, 666));
  CuckooHash cuckoo(sender_items.size());
  cuckoo.Insert(sender_items);
  cuckoo.FillRandom(cuckoo_prng);
  const size_t cuckoosize = cuckoo.cuckoolen_;

  // 3. Build S3R inputs aligned with the cuckoo bins
  S3RSenderInput s3r_sender_in;
  S3RReceiverInput s3r_receiver_in;
  BuildRandomS3RInputs(cuckoosize, cfg.dnum, cfg.mode, cfg.threshold, 2025,
                       s3r_sender_in, s3r_receiver_in);

  std::vector<int64_t> sendershares, receivershares;
  RunS3RPair(s3r_sender_in, s3r_receiver_in, cfg.beaver, sendershares,
             receivershares, cfg.verify, "Semi2k-S3R (ECDH)");

  // 4. Run ECDH-PFRPSI via libOTe / coproto coroutine architecture
  auto socks = coproto::LocalAsyncSocket::makePair();
  oc::PRNG sender_prng(oc::block(707, 808));
  oc::PRNG receiver_prng(oc::block(909, 1010));
  std::vector<int32_t> psi_result;

  auto t0 = std::chrono::high_resolution_clock::now();
  auto [r_s, r_r] = coproto::sync_wait(macoro::when_all_ready(
      EcdhPsiSend(socks[0], cuckoo, receiver_items.size(), sendershares,
                  sender_prng, cfg.threads),
      EcdhPsiRecv(socks[1], receiver_items, sender_items.size(), receivershares,
                  psi_result, receiver_prng, cfg.threads)));
  r_s.result();
  r_r.result();
  auto t1 = std::chrono::high_resolution_clock::now();

  std::sort(psi_result.begin(), psi_result.end());
  PrintCommStats("ECDH-PFRPSI", socks[0], socks[1],
                 std::chrono::duration<double>(t1 - t0).count());

  if (cfg.verify) {
    auto expected_pred = EvalS3RPlaintext(s3r_sender_in, s3r_receiver_in);
    std::vector<int32_t> expected_idx;
    for (size_t bin = 0; bin < cuckoosize; ++bin) {
      int64_t orig = cuckoo.item_index_[bin];
      if (orig >= 0 && static_cast<size_t>(orig) < overlap &&
          expected_pred[bin] != 0) {
        expected_idx.push_back(static_cast<int32_t>(orig));
      }
    }
    std::sort(expected_idx.begin(), expected_idx.end());
    if (psi_result != expected_idx) {
      throw std::runtime_error(
          "ECDH-PFRPSI verification failed! got=" +
          std::to_string(psi_result.size()) +
          ", expected=" + std::to_string(expected_idx.size()));
    }
    std::cout << "[ECDH-PFRPSI] Verified intersection size = "
              << psi_result.size() << " (100% exact match)\n";
  }
}

}  // namespace

int main(int argc, char** argv) {
  try {
    Config cfg = ParseArgs(argc, argv);
    omp_set_num_threads(static_cast<int>(cfg.threads));

    std::cout << "P^2FRPSI (CMake + libOTe + C++ Semi2k)\n"
              << "  n=" << cfg.n << ", dnum=" << cfg.dnum
              << ", mode="
              << (cfg.mode == S3RMode::Formula ? "formula(S3R)"
                                               : "threshold(S3R_t)")
              << ", beaver="
              << (cfg.beaver == BeaverMode::OT ? "OT(SoftSpokenShOt)"
                                               : "TrustedDealer")
              << ", threads=" << cfg.threads << "\n";

    if (cfg.protocol == "s3r") {
      S3RSenderInput si;
      S3RReceiverInput ri;
      BuildRandomS3RInputs(cfg.n, cfg.dnum, cfg.mode, cfg.threshold, 2024, si,
                           ri);
      std::vector<int64_t> ss, rs;
      RunS3RPair(si, ri, cfg.beaver, ss, rs, cfg.verify, "Semi2k-S3R");
    } else if (cfg.protocol == "vole") {
      RunVolePfrPSI(cfg);
    } else if (cfg.protocol == "ecdh") {
      RunEcdhPfrPSI(cfg);
    } else if (cfg.protocol == "all") {
      RunVolePfrPSI(cfg);
      RunEcdhPfrPSI(cfg);
    } else {
      throw std::invalid_argument("Unknown --protocol: " + cfg.protocol);
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  }
}
