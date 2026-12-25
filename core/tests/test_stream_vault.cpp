#include "bvm_stream_vault.h"
#include "pii/pii_simd_scan.hpp"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_sv(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[stream_vault]: %s\n", name); ++fails; }
}

std::string stream_redact(bvm_stream_vault_t* sv, const std::string& input, size_t split) {
  std::string out;
  char buf[1024]{};
  size_t olen = 0;
  size_t pos = 0;
  while (pos < input.size()) {
    size_t step = (pos == 0 && split > 0 && split < input.size()) ? split : (input.size() - pos);
    if (bvm_stream_vault_redact_chunk(sv, input.data() + pos, step, buf, sizeof(buf), &olen) == BVM_OK && olen > 0) {
      out.append(buf, olen);
    }
    pos += step;
  }
  if (bvm_stream_vault_redact_flush(sv, buf, sizeof(buf), &olen) == BVM_OK && olen > 0) {
    out.append(buf, olen);
  }
  return out;
}

std::string stream_restore(bvm_stream_vault_t* sv, const std::string& input, size_t split) {
  std::string out;
  char buf[1024]{};
  size_t olen = 0;
  size_t pos = 0;
  while (pos < input.size()) {
    size_t step = (pos == 0 && split > 0 && split < input.size()) ? split : (input.size() - pos);
    if (bvm_stream_vault_restore_chunk(sv, input.data() + pos, step, buf, sizeof(buf), &olen) == BVM_OK && olen > 0) {
      out.append(buf, olen);
    }
    pos += step;
  }
  if (bvm_stream_vault_restore_flush(sv, buf, sizeof(buf), &olen) == BVM_OK && olen > 0) {
    out.append(buf, olen);
  }
  return out;
}

void test_simd_parity(int& fails) {
  uint32_t state = 0x12345678u;
  auto next = [&]() { state ^= state << 13; state ^= state >> 17; state ^= state << 5; return state; };
  const char pool[] = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ@+-._ \n";
  for (int t = 0; t < 3000; ++t) {
    const size_t len = (t % 30 == 0) ? ((next() % 4096u) + 1u) : ((next() % 256u) + 1u);
    std::string s(len, ' ');
    for (size_t i = 0; i < len; ++i) {
      s[i] = pool[next() % (sizeof(pool) - 1)];
    }
    const size_t start = (t % 3 == 0 && len > 1) ? (next() % len) : 0;
    size_t pos = start;
    while (pos < len) {
      const size_t a = bvm_pii_simd::find_trigger(s.data(), pos, len);
      const size_t b = bvm_pii_simd::find_trigger_scalar(s.data(), pos, len);
      if (a != b) {
        check_sv(false, "simd vs scalar trigger mismatch", fails);
        return;
      }
      if (a >= len) break;
      pos = a + 1;
    }
    pos = start;
    while (pos < len) {
      const size_t a = bvm_pii_simd::find_candidate(s.data(), pos, len);
      const size_t b = bvm_pii_simd::find_candidate_scalar(s.data(), pos, len);
      if (a != b) {
        check_sv(false, "simd vs scalar candidate mismatch", fails);
        return;
      }
      if (a >= len) break;
      pos = a + 1;
    }
  }
}

void test_every_byte_split(int& fails) {
  const uint8_t key[32]{7};
  const char* secrets[4] = {
    "sk-live-abcdef1234567890",
    "4532015112830366",
    "DE89370400440532013000",
    "alice@enterprise.org"
  };
  for (int k = 0; k < 4; ++k) {
    const std::string sec = secrets[k];
    const std::string full = "prefix=" + sec + " suffix";
    for (size_t split = 1; split < full.size(); ++split) {
      bvm_stream_vault_t* sv = bvm_stream_vault_create(key, "split-test");
      const std::string red = stream_redact(sv, full, split);
      if (red.find(sec) != std::string::npos) {
        check_sv(false, "split secret leaked", fails);
        bvm_stream_vault_destroy(sv);
        return;
      }
      for (size_t rsplit = 1; rsplit < red.size(); ++rsplit) {
        const std::string rest = stream_restore(sv, red, rsplit);
        if (rest != full) {
          check_sv(false, "split placeholder restore mismatch", fails);
          bvm_stream_vault_destroy(sv);
          return;
        }
      }
      bvm_stream_vault_destroy(sv);
    }
  }
}

void test_multi_chunk_byte_by_byte(int& fails) {
  const uint8_t key[32]{11};
  const std::string full = "key=sk-stream1234567890abcd card=4532 0151 1283 0366 ok";
  bvm_stream_vault_t* sv = bvm_stream_vault_create(key, "byte-by-byte");
  std::string red, rest;
  char buf[512]{};
  size_t olen = 0;
  for (size_t i = 0; i < full.size(); ++i) {
    check_sv(bvm_stream_vault_redact_chunk(sv, full.data() + i, 1, buf, sizeof(buf), &olen) == BVM_OK,
             "byte redact ok", fails);
    if (olen > 0) red.append(buf, olen);
  }
  bvm_stream_vault_redact_flush(sv, buf, sizeof(buf), &olen);
  if (olen > 0) red.append(buf, olen);
  check_sv(red.find("sk-stream1234567890abcd") == std::string::npos, "1-byte key redacted", fails);
  check_sv(red.find("4532 0151 1283 0366") == std::string::npos, "1-byte cc redacted", fails);
  for (size_t i = 0; i < red.size(); ++i) {
    check_sv(bvm_stream_vault_restore_chunk(sv, red.data() + i, 1, buf, sizeof(buf), &olen) == BVM_OK,
             "byte restore ok", fails);
    if (olen > 0) rest.append(buf, olen);
  }
  bvm_stream_vault_restore_flush(sv, buf, sizeof(buf), &olen);
  if (olen > 0) rest.append(buf, olen);
  check_sv(rest == full, "1-byte exact restore", fails);
  bvm_stream_vault_destroy(sv);
}

}  // namespace

int run_stream_vault_tests() {
  int fails = 0;
  test_simd_parity(fails);
  test_every_byte_split(fails);
  test_multi_chunk_byte_by_byte(fails);
  return fails;
}
