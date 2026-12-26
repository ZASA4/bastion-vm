#include "bvm_enclave_mem.h"
#include "bvm_crypto.h"

#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

namespace {

size_t os_page_size() {
  const long ps = ::sysconf(_SC_PAGESIZE);
  return (ps > 0) ? static_cast<size_t>(ps) : 4096u;
}

size_t round_up(size_t n, size_t align) {
  return ((n + align - 1u) / align) * align;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_enclave_alloc(size_t len, bvm_enclave_buf_t* out) {
  if (!out || len == 0 || len > (1u << 24)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  const size_t ps = os_page_size();
  const size_t inner_need = len + 16u;  // 8B leading canary + 8B trailing canary
  const size_t data_len = round_up(inner_need, ps);
  const size_t map_len = ps + data_len + ps;

  void* base = ::mmap(nullptr, map_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (base == MAP_FAILED) return BVM_ERR_INTERNAL;

  uint8_t* data_page = static_cast<uint8_t*>(base) + ps;
  if (::mprotect(data_page, data_len, PROT_READ | PROT_WRITE) != 0) {
    ::munmap(base, map_len);
    return BVM_ERR_INTERNAL;
  }

  if (::mlock(data_page, data_len) == 0) out->mlocked = 1;
#ifdef MADV_DONTDUMP
  if (::madvise(data_page, data_len, MADV_DONTDUMP) == 0) out->dump_protected = 1;
#elif defined(MADV_ZERO_WIRED_PAGES)
  if (::madvise(data_page, data_len, MADV_ZERO_WIRED_PAGES) == 0) out->dump_protected = 1;
#endif

  uint8_t rnd[16]{};
  if (bvm_random_bytes(rnd, sizeof(rnd)) != BVM_OK) {
    std::memset(rnd, 0xa5, sizeof(rnd));
  }
  std::memcpy(&out->canary_lo, rnd, 8);
  std::memcpy(&out->canary_hi, rnd + 8, 8);
  bvm_secure_zero(rnd, sizeof(rnd));

  std::memcpy(data_page, &out->canary_lo, 8);
  std::memcpy(data_page + 8 + len, &out->canary_hi, 8);
  out->ptr = data_page + 8;
  out->len = len;
  out->mapping = base;
  out->map_len = map_len;
  return BVM_OK;
}

BVM_API int32_t bvm_enclave_verify(const bvm_enclave_buf_t* buf) {
  if (!buf || !buf->ptr || !buf->mapping || buf->len == 0) return BVM_ERR_INVALID_ARG;
  const uint8_t* data_page = static_cast<const uint8_t*>(buf->ptr) - 8;
  uint64_t lo = 0, hi = 0;
  std::memcpy(&lo, data_page, 8);
  std::memcpy(&hi, data_page + 8 + buf->len, 8);
  const int ok_lo = bvm_ct_equal(reinterpret_cast<const uint8_t*>(&lo),
                                 reinterpret_cast<const uint8_t*>(&buf->canary_lo), 8);
  const int ok_hi = bvm_ct_equal(reinterpret_cast<const uint8_t*>(&hi),
                                 reinterpret_cast<const uint8_t*>(&buf->canary_hi), 8);
  return (ok_lo && ok_hi) ? BVM_OK : BVM_ERR_TAMPERED;
}

BVM_API void bvm_enclave_free(bvm_enclave_buf_t* buf) {
  if (!buf || !buf->mapping || buf->map_len == 0) return;
  const size_t ps = os_page_size();
  uint8_t* data_page = static_cast<uint8_t*>(buf->mapping) + ps;
  const size_t data_len = buf->map_len - 2u * ps;
  bvm_secure_zero(data_page, data_len);
  if (buf->mlocked) ::munlock(data_page, data_len);
  ::munmap(buf->mapping, buf->map_len);
  bvm_secure_zero(buf, sizeof(*buf));
}

}  // extern "C"
