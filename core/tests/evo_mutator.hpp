#ifndef BVM_EVO_MUTATOR_HPP
#define BVM_EVO_MUTATOR_HPP

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace bvm_evo {

struct Rng {
  uint64_t s = 0xE70F022BADC0FFEEULL;
  uint64_t next() noexcept {
    uint64_t x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; s = x; return x;
  }
  size_t range(size_t n) noexcept { return n == 0 ? 0 : static_cast<size_t>(next() % n); }
};

class CoverageCorpus {
 public:
  static constexpr size_t kMaxSeeds = 64u;
  static constexpr size_t kBitmapBits = 4096u;

  void add_initial(const std::string& seed) {
    if (seeds_.size() < kMaxSeeds) seeds_.push_back(seed);
  }

  bool record_novelty(uint32_t target, int32_t rc, uint32_t aux, const std::string& input) {
    uint32_t h = (target * 2654435761u) ^ (static_cast<uint32_t>(rc) * 40503u) ^ (aux * 12289u);
    h &= (kBitmapBits - 1u);
    const size_t word = h >> 6;
    const uint64_t mask = 1ULL << (h & 63u);
    if ((bitmap_[word] & mask) != 0ULL) return false;
    bitmap_[word] |= mask;
    ++novel_edges_;
    if (seeds_.size() < kMaxSeeds && input.size() <= 192u) seeds_.push_back(input);
    return true;
  }

  const std::string& pick(Rng& rng) const {
    return seeds_[rng.range(seeds_.size())];
  }

  size_t novel_edges() const noexcept { return novel_edges_; }
  size_t size() const noexcept { return seeds_.size(); }

 private:
  std::vector<std::string> seeds_;
  uint64_t bitmap_[kBitmapBits / 64u]{};
  size_t novel_edges_ = 0;
};

inline void mutate(std::string& buf, Rng& rng, const CoverageCorpus& corpus) {
  static const char kB64[] = "YWJj";
  static const char* const kSplices[] = {"{\"a\":1}", "/**/", "$(id)", "' OR '1'='1", "[]", "\xD0\xB0", "\\x00"};
  const size_t op = rng.range(8u);
  if (buf.empty()) buf = "A";
  switch (op) {
    case 0: {  // Bitflip
      const size_t idx = rng.range(buf.size());
      buf[idx] = static_cast<char>(static_cast<uint8_t>(buf[idx]) ^ (1u << rng.range(8u)));
      break;
    }
    case 1: {  // Byte-splice from corpus
      const std::string& other = corpus.pick(rng);
      if (!other.empty() && buf.size() < 160u) {
        const size_t pos = rng.range(other.size());
        const size_t len = std::min<size_t>(other.size() - pos, 8u);
        buf.append(other, pos, len);
      }
      break;
    }
    case 2: {  // Boundary integer injection
      static const uint8_t kBounds[] = {0x00, 0x01, 0x7f, 0x80, 0xff};
      buf[rng.range(buf.size())] = static_cast<char>(kBounds[rng.range(5u)]);
      break;
    }
    case 3:  // UTF-8 Cyrillic homoglyph injection
      if (buf.size() < 160u) buf.insert(rng.range(buf.size()), "\xD0\xB0");
      break;
    case 4:  // Base64 fragment wrap
      if (buf.size() < 160u) buf.append(kB64, 4);
      break;
    case 5:  // Quote / SQL comment split
      if (buf.size() < 160u) buf.insert(rng.range(buf.size()), "/**/");
      break;
    case 6: {  // Nested JSON/SQL/Shell grammar splice
      const char* s = kSplices[rng.range(7u)];
      if (buf.size() < 160u) buf.append(s);
      break;
    }
    default:  // Length truncation
      if (buf.size() > 1u) buf.resize(1u + rng.range(buf.size()));
      break;
  }
}

template <typename Pred>
inline std::string delta_shrink(std::string failing, Pred&& still_fails) {
  size_t n = 2;
  while (failing.size() >= 2) {
    const size_t chunk = std::max<size_t>(1, failing.size() / n);
    bool shrunk = false;
    for (size_t off = 0; off < failing.size(); off += chunk) {
      std::string cand = failing;
      cand.erase(off, std::min(chunk, cand.size() - off));
      if (!cand.empty() && still_fails(cand)) {
        failing.swap(cand);
        shrunk = true;
        n = std::max<size_t>(2, n - 1);
        break;
      }
    }
    if (!shrunk) {
      if (n >= failing.size()) break;
      n = std::min(failing.size(), n * 2);
    }
  }
  return failing;
}

}  // namespace bvm_evo

#endif  // BVM_EVO_MUTATOR_HPP
