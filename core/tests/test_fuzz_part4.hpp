#ifndef BVM_TEST_FUZZ_PART4_HPP
#define BVM_TEST_FUZZ_PART4_HPP

#include "bastion_vm.h"
#include "pii/pii_simd_scan.hpp"
#include "tests/test_fuzz_helpers.hpp"

#include <cstdio>
#include <cstring>
#include <string>

namespace bvm_fuzz {

inline int fuzz_pqc_tunnel_post_20000(Rng& rng, int& passed) {
  int fails = 0;
  uint8_t msg[64]{}, h1[32]{}, h2[32]{}, out64[64]{};
  // Pre-establish tunnel and ML-KEM-768 keys once so 20k cases run < 1s under ASan/TSan.
  uint8_t cli_sk[32]{0x15}, srv_sk[32]{0x25};
  uint8_t pq_pk[BVM_MLKEM768_PK_BYTES]{}, pq_sk[BVM_MLKEM768_SK_BYTES]{};
  bvm_mlkem768_keygen(pq_pk, pq_sk);
  bvm_tunnel_ctx_t cli{}, srv{};
  bvm_tunnel_init(&cli, BVM_TUNNEL_CLIENT, cli_sk);
  bvm_tunnel_init(&srv, BVM_TUNNEL_SERVER, srv_sk);
  uint8_t hello[BVM_TUNNEL_CLIENT_HELLO_BYTES]{}, exp_ack[32]{}, ack[32]{};
  bvm_tunnel_client_hello(&cli, srv.static_pk, pq_pk, hello, exp_ack);
  bvm_tunnel_server_accept(&srv, cli.static_pk, pq_sk, hello, ack);
  bvm_tunnel_client_finish(&cli, ack, exp_ack);
  bvm_tunnel_set_rekey_interval(&cli, 500u);
  bvm_tunnel_set_rekey_interval(&srv, 500u);

  for (int i = 0; i < 20000; ++i) {
    const size_t n = static_cast<size_t>(rng.next() % 48u);
    for (size_t j = 0; j < n; ++j) msg[j] = static_cast<uint8_t>(rng.next() & 0xffu);
    if (i < 10000) {
      bvm_sha3_256(msg, n, h1);
      bvm_sha3_256(msg, n, h2);
      if (std::memcmp(h1, h2, 32) != 0) ++fails;
      else ++passed;
    } else if (i < 15000) {
      bvm_shake256(msg, n, out64, 64);
      uint8_t chk[32]{};
      bvm_shake256(msg, n, chk, 32);
      if (std::memcmp(out64, chk, 32) != 0) ++fails;
      else ++passed;
    } else {
      uint8_t frame[128]{}, pt[128]{};
      size_t fl = 0, pl = 0;
      if (bvm_tunnel_seal(&cli, msg, n, frame, sizeof(frame), &fl) != BVM_OK) { ++fails; continue; }
      if ((i & 7) == 0 && frame[12] == 0u) {
        frame[fl - 1] ^= 0x02u;
        if (bvm_tunnel_open(&srv, frame, fl, pt, sizeof(pt), &pl) != BVM_ERR_AUTH_FAIL) ++fails;
        else ++passed;
      } else {
        if (bvm_tunnel_open(&srv, frame, fl, pt, sizeof(pt), &pl) != BVM_OK || pl != n ||
            (n > 0 && std::memcmp(msg, pt, n) != 0)) ++fails;
        else ++passed;
      }
    }
  }
  bvm_tunnel_destroy(&cli);
  bvm_tunnel_destroy(&srv);
  return fails;
}

inline int fuzz_smt_rollout_20000(Rng& rng, int& passed) {
  int fails = 0;
  for (int i = 0; i < 20000; ++i) {
    const double cap = static_cast<double>(rng.next() % 1000u) + 1.0;
    const uint32_t tool = (rng.next() % 4u) + 1u;
    const uint32_t rmask = (rng.next() % 7u) + 1u;
    bvm_smt_policy_t a{}, b{};
    a.mode = BVM_SMT_DENY_OVERRIDES; a.default_verdict = BVM_SMT_DENY;
    a.rules[a.rule_count++] = bvm_smt_rule_t{tool, rmask, BVM_SMT_WILDCARD, BVM_SMT_ALLOW, 1, 1, 0, 0.0, cap};
    b = a;
    if ((i & 1) == 0) {
      b.rules[b.rule_count++] = bvm_smt_rule_t{tool, rmask, BVM_SMT_WILDCARD, BVM_SMT_ALLOW, 1, 1, 0, 0.0, cap * 0.5};
      bvm_smt_equiv_report_t rep{};
      if (bvm_smt_check_equiv(&a, &b, &rep) == BVM_OK && rep.equivalent == 1u) ++passed;
      else ++fails;
    } else {
      b.rules[0].amount_hi = cap + 0.01;
      bvm_smt_equiv_report_t rep{};
      if (bvm_smt_check_equiv(&a, &b, &rep) == BVM_OK && rep.equivalent == 0u && rep.witness.present == 1u) ++passed;
      else ++fails;
    }
  }
  return fails;
}

inline int fuzz_dlp_entropy_20000(Rng& rng, int& passed) {
  int fails = 0;
  const char* sql_bad = "SELECT 1; DROP TABLE accts; --";
  const char* prose = "Summarize the quarterly product roadmap in plain text.";
  const char* alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*";
  const size_t alen = std::strlen(alpha);
  char buf[40]{};
  for (int i = 0; i < 20000; ++i) {
    bvm_dlp_result_t r{};
    if ((i & 3) == 0) {
      if (bvm_dlp_classify(sql_bad, std::strlen(sql_bad), 4.5, &r) == BVM_OK &&
          (r.flags & BVM_DLP_SQL_DANGEROUS) != 0u) ++passed;
      else ++fails;
    } else if ((i & 3) == 1) {
      if (bvm_dlp_classify(prose, std::strlen(prose), 4.5, &r) == BVM_OK && r.blocked == 0u) ++passed;
      else ++fails;
    } else {
      const size_t n = 16u + static_cast<size_t>(rng.next() % 20u);
      for (size_t j = 0; j < n; ++j) buf[j] = alpha[rng.next() % alen];
      const double h = bvm_dlp_shannon_entropy(buf, n);
      if (h >= 0.0 && h <= 8.0001) ++passed;
      else ++fails;
    }
  }
  return fails;
}

inline int fuzz_cluster_crdt_20000(Rng& rng, int& passed) {
  int fails = 0;
  uint8_t s0[32]{0x81}, s1[32]{0x82}, pk0[32]{}, sk0[64]{}, pk1[32]{}, sk1[64]{};
  bvm_ed25519_keypair(s0, pk0, sk0);
  bvm_ed25519_keypair(s1, pk1, sk1);
  bvm_cluster_node_t* n0 = bvm_cluster_create(0, sk0);
  bvm_cluster_node_t* n1 = bvm_cluster_create(1, sk1);
  bvm_cluster_add_peer(n0, 1, pk1);
  bvm_cluster_add_peer(n1, 0, pk0);
  uint64_t expected_sum = 0;
  // Pre-generate 16 real signed messages to test commutative/idempotent merge + tamper rejection fast
  bvm_cluster_msg_t pool[16]{};
  for (int k = 0; k < 16; ++k) {
    const uint64_t d = static_cast<uint64_t>((k + 1) * 10);
    expected_sum += d;
    bvm_cluster_add_spend(n0, "fz", d, &pool[k]);
  }
  for (int i = 0; i < 20000; ++i) {
    const auto& m = pool[rng.next() % 16u];
    if ((i & 7) == 0) {
      bvm_cluster_msg_t bad = m;
      bad.value ^= 0x10u;
      if (bvm_cluster_apply_msg(n1, &bad) == BVM_ERR_AUTH_FAIL) ++passed;
      else ++fails;
    } else {
      if (bvm_cluster_apply_msg(n1, &m) == BVM_OK) ++passed;
      else ++fails;
    }
  }
  for (int k = 0; k < 16; ++k) bvm_cluster_apply_msg(n1, &pool[k]);
  if (bvm_cluster_global_spend(n1, "fz") != expected_sum) ++fails;
  bvm_cluster_destroy(n0);
  bvm_cluster_destroy(n1);
  return fails;
}

inline int fuzz_simd_aead_parity_20000(Rng& rng, int& passed) {
  int fails = 0;
  static const char pool[] = "abcdefgklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ@+-_ ";
  constexpr size_t plen = sizeof(pool) - 1u;
  uint8_t key[32]{0x33}, nonce[12]{0x44}, tag[16]{}, pt[128]{}, ct[128]{}, dec[128]{};
  char sbuf[160]{};
  for (int i = 0; i < 20000; ++i) {
    if ((i & 1) == 0) {
      const size_t n = 1u + static_cast<size_t>(rng.next() % 140u);
      for (size_t j = 0; j < n; ++j) sbuf[j] = pool[rng.next() % plen];
      const size_t start = static_cast<size_t>(rng.next() % n);
      const size_t a = bvm_pii_simd::find_candidate(sbuf, start, n);
      const size_t b = bvm_pii_simd::find_candidate_scalar(sbuf, start, n);
      if (a == b) ++passed;
      else ++fails;
    } else {
      const size_t n = static_cast<size_t>(rng.next() % 128u);
      nonce[0] = static_cast<uint8_t>(i & 0xff);
      nonce[1] = static_cast<uint8_t>((i >> 8) & 0xff);
      for (size_t j = 0; j < n; ++j) pt[j] = static_cast<uint8_t>(rng.next() & 0xffu);
      bvm_aead_encrypt(key, nonce, nullptr, 0, pt, n, ct, tag);
      if ((i & 7) == 1) {
        tag[i & 15] ^= 1u;
        if (bvm_aead_decrypt(key, nonce, nullptr, 0, ct, n, tag, dec) == BVM_ERR_AUTH_FAIL) ++passed;
        else ++fails;
      } else {
        if (bvm_aead_decrypt(key, nonce, nullptr, 0, ct, n, tag, dec) == BVM_OK &&
            (n == 0 || std::memcmp(pt, dec, n) == 0)) ++passed;
        else ++fails;
      }
    }
  }
  return fails;
}

}  // namespace bvm_fuzz

#endif  // BVM_TEST_FUZZ_PART4_HPP
