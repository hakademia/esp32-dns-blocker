// Domain lookup and DNS message handling.
// Plain C++ with no Arduino code, so the tests also run on a computer.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dnsblock {

// 40-bit hash of a lowercase domain. tools/build_blocklist.py has the same one.
uint64_t hashDomain(const char* name, size_t length);

enum class Verdict { NotListed, Blocked, Allowed };

// Read-only view of blocklist.bin. The data must outlive this object.
class Blocklist {
 public:
  // Checks the header, the sizes and the CRC.
  bool open(const uint8_t* data, size_t size);

  // Checks the domain, then each parent. The most specific rule wins.
  Verdict lookup(const char* name) const;

  uint32_t blockedCount() const { return blockedCount_; }

 private:
  const uint8_t* blocked_ = nullptr;
  const uint8_t* allowed_ = nullptr;
  uint32_t blockedCount_ = 0;
  uint32_t allowedCount_ = 0;
};

struct Question {
  char name[254];   // lowercase, without the final dot
  uint16_t type;
  size_t end;       // offset just after the question
  bool isHostname;  // false when the name has unusual bytes
};

enum class Message { Query, Response };

// Reads the header and the only question of a DNS message.
bool parseQuestion(const uint8_t* data, size_t size, Message kind,
                   Question& question);

// Header, longest name, type and class.
constexpr size_t kMaxReply = 12 + 255 + 4;

enum class Rcode : uint8_t { ServFail = 2, NxDomain = 3 };

// Writes an answer without records. Returns its size, or 0 if it does not fit.
size_t makeReply(const uint8_t* query, const Question& question, Rcode rcode,
                 uint8_t* out, size_t capacity);

}  // namespace dnsblock
