#ifndef BVM_BENCH_PHASE8_HPP
#define BVM_BENCH_PHASE8_HPP

#include "bastion_vm.h"
#include "bench/bench_json.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace bvm_bench {

inline std::string b64url_encode(const uint8_t* data, size_t len) {
  static const char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve((len * 4 + 2) / 3);
  for (size_t i = 0; i < len; i += 3) {
    const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                       (i + 1 < len ? static_cast<uint32_t>(data[i + 1]) << 8 : 0u) |
                       (i + 2 < len ? static_cast<uint32_t>(data[i + 2]) : 0u);
    out.push_back(kTab[(v >> 18) & 63u]);
    out.push_back(kTab[(v >> 12) & 63u]);
    if (i + 1 < len) out.push_back(kTab[(v >> 6) & 63u]);
    if (i + 2 < len) out.push_back(kTab[v & 63u]);
  }
  return out;
}

inline void hmac_sha256_bench(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]) {
  uint8_t kpad[64]{};
  if (klen <= 64) {
    if (klen > 0) std::memcpy(kpad, key, klen);
  } else {
    bvm_sha256(key, klen, kpad);
  }
  uint8_t inner[64]{}, outer[64]{};
  for (int i = 0; i < 64; ++i) {
    inner[i] = kpad[i] ^ 0x36u;
    outer[i] = kpad[i] ^ 0x5cu;
  }
  std::vector<uint8_t> buf(64 + mlen);
  std::memcpy(buf.data(), inner, 64);
  if (mlen > 0) std::memcpy(buf.data() + 64, msg, mlen);
  uint8_t ih[32]{};
  bvm_sha256(buf.data(), buf.size(), ih);
  uint8_t obuf[96]{};
  std::memcpy(obuf, outer, 64);
  std::memcpy(obuf + 64, ih, 32);
  bvm_sha256(obuf, sizeof(obuf), out);
}

inline void bench_phase8_suite(Metrics& m, const bvm_program_t& prog,
                               const uint8_t key[32], const uint8_t pk[32], const uint8_t sk[64]) {
  // 1. Honest split identity metrics: SPIFFE URI parse, JWT HS256 verify, JWT EdDSA verify
  const char* sp_uri = "spiffe://corp.internal/agent/planner";
  char sdom[64]{}, spth[64]{};
  constexpr int kSpIters = 10000;
  auto tsp0 = Clock::now();
  for (int i = 0; i < kSpIters; ++i) {
    bvm_spiffe_validate(sp_uri, std::strlen(sp_uri), "corp.internal", sdom, sizeof(sdom), spth, sizeof(spth));
  }
  m.spiffe_uri_parse_ns = (us_since(tsp0) * 1000.0) / kSpIters;

  const std::string hs_hdr = R"({"alg":"HS256","typ":"JWT"})";
  const std::string ed_hdr = R"({"alg":"EdDSA","typ":"JWT"})";
  const std::string pay = R"({"iss":"https://idp.corp","aud":"bastion","sub":"a1","exp":1900000000})";
  const std::string hs_in = b64url_encode(reinterpret_cast<const uint8_t*>(hs_hdr.data()), hs_hdr.size()) + "." +
                            b64url_encode(reinterpret_cast<const uint8_t*>(pay.data()), pay.size());
  uint8_t hmac[32]{};
  hmac_sha256_bench(key, 32, reinterpret_cast<const uint8_t*>(hs_in.data()), hs_in.size(), hmac);
  const std::string jwt_hs = hs_in + "." + b64url_encode(hmac, 32);

  const std::string ed_in = b64url_encode(reinterpret_cast<const uint8_t*>(ed_hdr.data()), ed_hdr.size()) + "." +
                            b64url_encode(reinterpret_cast<const uint8_t*>(pay.data()), pay.size());
  uint8_t esig[64]{};
  bvm_ed25519_sign(reinterpret_cast<const uint8_t*>(ed_in.data()), ed_in.size(), sk, esig);
  const std::string jwt_ed = ed_in + "." + b64url_encode(esig, 64);

  bvm_auth_policy_t hp{};
  hp.pinned_alg = BVM_AUTH_ALG_HS256; hp.verify_key = key; hp.verify_key_len = 32;
  hp.expected_iss = "https://idp.corp"; hp.expected_aud = "bastion"; hp.now_unix_s = 1760000000; hp.clock_skew_s = 30;
  bvm_auth_policy_t ep = hp;
  ep.pinned_alg = BVM_AUTH_ALG_EDDSA; ep.verify_key = pk; ep.verify_key_len = 32;
  bvm_auth_claims_t cl{};
  auto ths0 = Clock::now();
  for (int i = 0; i < 200; ++i) bvm_jwt_verify(jwt_hs.data(), jwt_hs.size(), &hp, &cl);
  m.jwt_hs256_verify_us = us_since(ths0) / 200.0;
  auto ted0 = Clock::now();
  for (int i = 0; i < 100; ++i) bvm_jwt_verify(jwt_ed.data(), jwt_ed.size(), &ep, &cl);
  m.jwt_eddsa_verify_us = us_since(ted0) / 100.0;

  // 2. X.509 v3 3-tier CA Chain + CRL Verification
  uint8_t rs[32]{0xA1}, is[32]{0xA2}, ls[32]{0xA3};
  uint8_t rpk[32]{}, rsk[64]{}, ipk[32]{}, isk[64]{}, lpk[32]{}, lsk[64]{};
  bvm_ed25519_keypair(rs, rpk, rsk); bvm_ed25519_keypair(is, ipk, isk); bvm_ed25519_keypair(ls, lpk, lsk);
  constexpr uint64_t kNow = 1760000100ull;
  uint8_t rder[BVM_X509_MAX_DER_BYTES]{}, ider[BVM_X509_MAX_DER_BYTES]{}, lder[BVM_X509_MAX_DER_BYTES]{}, crl[2048]{};
  size_t rlen = 0, ilen = 0, llen = 0, clen = 0;
  bvm_x509_cert_params_t rp{1, 1, 1, 1, kNow - 3600, kNow + 86400, "RootCA", "RootCA", nullptr, {}, {}};
  std::memcpy(rp.subject_ed_pk, rpk, 32); std::memcpy(rp.issuer_ed_sk, rsk, 64);
  bvm_x509_cert_params_t ip{2, 1, 1, 0, kNow - 3600, kNow + 86400, "RootCA", "IntCA", nullptr, {}, {}};
  std::memcpy(ip.subject_ed_pk, ipk, 32); std::memcpy(ip.issuer_ed_sk, rsk, 64);
  bvm_x509_cert_params_t lp{3, 0, 0, 0, kNow - 3600, kNow + 86400, "IntCA", "leaf", "spiffe://corp/a", {}, {}};
  std::memcpy(lp.subject_ed_pk, lpk, 32); std::memcpy(lp.issuer_ed_sk, isk, 64);
  bvm_x509_build_cert(&rp, rder, sizeof(rder), &rlen);
  bvm_x509_build_cert(&ip, ider, sizeof(ider), &ilen);
  bvm_x509_build_cert(&lp, lder, sizeof(lder), &llen);
  const uint64_t rev[1] = {99ull};
  bvm_x509_build_crl("IntCA", kNow - 60, kNow + 3600, rev, 1, isk, crl, sizeof(crl), &clen);
  const uint8_t* ch[2] = {lder, ider}; const size_t chlen[2] = {llen, ilen};
  bvm_x509_cert_t leaf{};
  auto tx0 = Clock::now();
  for (int i = 0; i < 20; ++i) bvm_x509_verify_chain(ch, chlen, 2, rder, rlen, crl, clen, kNow, &leaf);
  m.x509_chain_verify_us = us_since(tx0) / 20.0;

  // 3. FROST 3-of-5 Threshold Ed25519 Signing (Round 1 + Round 2 + Aggregate)
  bvm_frost_vss_commit_t coms[5]{}; bvm_frost_share_t dsh[5][5]{}; bvm_frost_keypkg_t pkgs[5]{};
  for (uint8_t d = 0; d < 5; ++d) {
    uint8_t sd[32]{}; sd[0] = static_cast<uint8_t>(0xB0 + d);
    bvm_frost_dkg_deal(static_cast<uint8_t>(d + 1), 3, 5, sd, &coms[d], dsh[d]);
  }
  for (uint8_t r = 0; r < 5; ++r) {
    bvm_frost_share_t mine[5]{};
    for (uint8_t d = 0; d < 5; ++d) mine[d] = dsh[d][r];
    bvm_frost_dkg_finalize(static_cast<uint8_t>(r + 1), 3, 5, mine, coms, &pkgs[r]);
  }
  const uint8_t fmsg[] = "frost-bench";
  const uint8_t fidx[3] = {0, 2, 4};
  auto tf0 = Clock::now();
  for (int it = 0; it < 5; ++it) {
    bvm_frost_nonce_secret_t ns[3]{}; bvm_frost_nonce_commit_t nc[3]{}; bvm_frost_sig_share_t ss[3]{};
    for (uint8_t i = 0; i < 3; ++i) {
      uint8_t rseed[32]{}; rseed[0] = static_cast<uint8_t>(0xC0 + i + it * 3);
      bvm_frost_commit(&pkgs[fidx[i]], rseed, &ns[i], &nc[i]);
    }
    for (uint8_t i = 0; i < 3; ++i) bvm_frost_sign_share(&pkgs[fidx[i]], &ns[i], nc, 3, fmsg, sizeof(fmsg) - 1, &ss[i]);
    uint8_t fsig[64]{}, blm = 0;
    bvm_frost_aggregate(&pkgs[0], nc, ss, 3, fmsg, sizeof(fmsg) - 1, fsig, &blm);
  }
  m.frost_3of5_sign_us = us_since(tf0) / 5.0;

  // 4. ZK Set-Membership 1-of-4 Verify
  uint8_t spks[4][32]{}, ssks[4][32]{};
  const uint8_t* spk_ptrs[4]{};
  for (int i = 0; i < 4; ++i) {
    uint8_t sd[32]{}, es[64]{}, az[64]{};
    sd[0] = static_cast<uint8_t>(0xD0 + i);
    bvm_ed25519_keypair(sd, spks[i], es);
    bvm_sha512(sd, 32, az);
    az[0] &= 248u; az[31] &= 127u; az[31] |= 64u;
    std::memcpy(ssks[i], az, 32);
    spk_ptrs[i] = spks[i];
  }
  bvm_zk_set_proof_t zsp{};
  const uint8_t zctx[] = "bench-set", zrnd[32]{0x55};
  bvm_zk_prove_set_member(spk_ptrs, 4, 2, ssks[2], zctx, sizeof(zctx) - 1, zrnd, &zsp);
  auto tzs0 = Clock::now();
  for (int i = 0; i < 5; ++i) bvm_zk_verify_set_member(spk_ptrs, 4, zctx, sizeof(zctx) - 1, &zsp);
  m.zk_set_member_verify_us = us_since(tzs0) / 5.0;

  // 5. eBPF Pre-JIT Verifier, Multimodal Scan, Pickle Scan, gRPC ExtProc, HSM Re-Wrap
  bvm_static_verify_report_t srep{};
  auto teb0 = Clock::now();
  for (int i = 0; i < 500; ++i) bvm_verify_bytecode(&prog, &srep);
  m.ebpf_verify_us = us_since(teb0) / 500.0;

  const uint8_t pdf[] = "%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (1) >> >> endobj\n";
  bvm_media_scan_result_t mres{};
  auto tmm0 = Clock::now();
  for (int i = 0; i < 200; ++i) bvm_multimodal_scan(pdf, sizeof(pdf) - 1, &mres);
  m.multimodal_scan_us = us_since(tmm0) / 200.0;

  const uint8_t pkl[] = "cos\nsystem\n(S'id'\ntR.";
  bvm_model_scan_result_t mdres{};
  auto tpk0 = Clock::now();
  for (int i = 0; i < 500; ++i) bvm_model_scan_pickle(pkl, sizeof(pkl) - 1, &mdres);
  m.pickle_scan_us = us_since(tpk0) / 500.0;

  const uint8_t gpl[] = "Summarize the quarterly engineering status report.";
  uint8_t gframe[128]{}, gresp[4608]{}; size_t gflen = 0, grlen = 0;
  bvm_grpc_frame_encode(0, gpl, sizeof(gpl) - 1, gframe, sizeof(gframe), &gflen);
  bvm_extproc_decision_t gdec{};
  std::vector<double> glat; glat.reserve(100);
  for (int i = 0; i < 100; ++i) {
    auto tg0 = Clock::now();
    bvm_grpc_inspect_extproc(key, "bench", gframe, gflen, &gdec, gresp, sizeof(gresp), &grlen);
    glat.push_back(us_since(tg0));
  }
  m.grpc_extproc_p50_us = median(glat);

  bvm_hsm_session_t* hs = nullptr;
  if (bvm_hsm_open(key, &hs) == BVM_OK) {
    uint8_t hpk[32]{}, dek[32]{0x42}, n1[12]{1}, n2[12]{2};
    bvm_hsm_wrapped_dek_t w1{}, w2{};
    bvm_hsm_generate_key(hs, 1, BVM_HSM_USAGE_WRAP_ONLY, hpk);
    bvm_hsm_generate_key(hs, 2, BVM_HSM_USAGE_WRAP_ONLY, hpk);
    bvm_hsm_wrap_dek(hs, 1, dek, 32, n1, &w1);
    auto thm0 = Clock::now();
    for (int i = 0; i < 200; ++i) bvm_hsm_rewrap_dek(hs, &w1, 2, n2, &w2);
    m.hsm_rewrap_dek_us = us_since(thm0) / 200.0;
    bvm_hsm_close(hs);
  }
}

}  // namespace bvm_bench

#endif  // BVM_BENCH_PHASE8_HPP