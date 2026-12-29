#include "dnsblock.h"

#include <string.h>

namespace dnsblock {
namespace {

constexpr size_t kHeaderSize = 32;
constexpr size_t kHashBytes = 5;
constexpr size_t kDnsHeaderSize = 12;

uint32_t readLe32(const uint8_t* p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 |
         uint32_t(p[3]) << 24;
}

uint16_t readBe16(const uint8_t* p) { return uint16_t(p[0] << 8 | p[1]); }

uint32_t crc32(const uint8_t* data, size_t size) {
  uint32_t table[16];
  for (uint32_t i = 0; i < 16; i++) {
    uint32_t value = i;
    for (int bit = 0; bit < 4; bit++) {
      value = value & 1 ? value >> 1 ^ 0xEDB88320u : value >> 1;
    }
    table[i] = value;
  }
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < size; i++) {
    crc ^= data[i];
    crc = crc >> 4 ^ table[crc & 15];
    crc = crc >> 4 ^ table[crc & 15];
  }
  return ~crc;
}

// Binary search in a sorted array of big-endian hashes.
bool contains(const uint8_t* hashes, uint32_t count, uint64_t hash) {
  uint8_t key[kHashBytes];
  for (size_t i = 0; i < kHashBytes; i++) {
    key[i] = uint8_t(hash >> (8 * (kHashBytes - 1 - i)));
  }
  uint32_t low = 0;
  uint32_t high = count;
  while (low < high) {
    const uint32_t middle = low + (high - low) / 2;
    const int order = memcmp(hashes + size_t(middle) * kHashBytes, key,
                             kHashBytes);
    if (order == 0) return true;
    if (order < 0) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return false;
}

}  // namespace

uint64_t hashDomain(const char* name, size_t length) {
  uint64_t value = 0xCBF29CE484222325ull;
  for (size_t i = 0; i < length; i++) {
    value = (value ^ uint8_t(name[i])) * 0x100000001B3ull;
  }
  return (value ^ value >> 40) & 0xFFFFFFFFFFull;
}

bool Blocklist::open(const uint8_t* data, size_t size) {
  *this = Blocklist();
  if (size < kHeaderSize || memcmp(data, "DNSB", 4) != 0 || data[4] != 1 ||
      data[5] != kHashBytes) {
    return false;
  }
  const uint32_t blocked = readLe32(data + 8);
  const uint32_t allowed = readLe32(data + 12);
  const uint64_t bodySize = (uint64_t(blocked) + allowed) * kHashBytes;
  if (bodySize > size - kHeaderSize) return false;
  const uint8_t* body = data + kHeaderSize;
  if (crc32(body, size_t(bodySize)) != readLe32(data + 16)) return false;

  blocked_ = body;
  allowed_ = body + size_t(blocked) * kHashBytes;
  blockedCount_ = blocked;
  allowedCount_ = allowed;
  return true;
}

Verdict Blocklist::lookup(const char* name) const {
  // Stop before the top-level domain: the list never holds a single label.
  for (const char* dot; (dot = strchr(name, '.')) != nullptr; name = dot + 1) {
    const uint64_t hash = hashDomain(name, strlen(name));
    if (contains(allowed_, allowedCount_, hash)) return Verdict::Allowed;
    if (contains(blocked_, blockedCount_, hash)) return Verdict::Blocked;
  }
  return Verdict::NotListed;
}

bool parseQuestion(const uint8_t* data, size_t size, Message kind,
                   Question& question) {
  if (size < kDnsHeaderSize) return false;
  const bool isResponse = data[2] & 0x80;
  const uint8_t opcode = data[2] >> 3 & 15;
  if (isResponse != (kind == Message::Response) || opcode != 0 ||
      readBe16(data + 4) != 1) {
    return false;
  }

  size_t at = kDnsHeaderSize;
  size_t length = 0;
  question.isHostname = true;
  while (true) {
    if (at >= size) return false;
    const uint8_t label = data[at++];
    if (label == 0) break;
    // More than 63 means a compression pointer, not valid in a question.
    if (label > 63 || label > size - at) return false;
    if (length + (length > 0) + label >= sizeof(question.name)) return false;
    if (length > 0) question.name[length++] = '.';
    for (uint8_t i = 0; i < label; i++) {
      uint8_t c = data[at++];
      if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
      const bool usual = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                         c == '-' || c == '_';
      if (!usual) question.isHostname = false;
      question.name[length++] = char(c);
    }
  }
  question.name[length] = '\0';
  if (size - at < 4) return false;
  question.type = readBe16(data + at);
  question.end = at + 4;
  return true;
}

size_t makeReply(const uint8_t* query, const Question& question, Rcode rcode,
                 uint8_t* out, size_t capacity) {
  if (question.end > capacity) return 0;
  memcpy(out, query, question.end);
  out[2] = 0x80 | (query[2] & 0x01);  // response, same "recursion desired"
  out[3] = 0x80 | uint8_t(rcode);     // recursion available
  memset(out + 6, 0, 6);              // no records
  return question.end;
}

}  // namespace dnsblock
