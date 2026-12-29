// Runs the board's lookup and DNS code on a computer. test_blocker.py drives it.
//   host lookup <blocklist.bin>   reads names, prints "<hash> <verdict>"
//   host question <query|response>  reads hex messages, prints the question
//   host fuzz                     feeds random messages to the parser

#include <stdio.h>
#include <string.h>

#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "dnsblock.h"

using namespace dnsblock;

static int lookup(const char* path) {
  std::ifstream file(path, std::ios::binary);
  const std::vector<uint8_t> data((std::istreambuf_iterator<char>(file)), {});
  Blocklist list;
  if (!list.open(data.data(), data.size())) {
    puts("invalid");
    return 0;
  }
  const char* names[] = {"not-listed", "blocked", "allowed"};
  for (std::string name; std::getline(std::cin, name);) {
    printf("%010llx %s\n",
           (unsigned long long)hashDomain(name.data(), name.size()),
           names[int(list.lookup(name.c_str()))]);
  }
  return 0;
}

static int question(Message kind) {
  for (std::string line; std::getline(std::cin, line);) {
    std::vector<uint8_t> data;
    for (size_t i = 0; i + 1 < line.size(); i += 2) {
      data.push_back(uint8_t(std::stoi(line.substr(i, 2), nullptr, 16)));
    }
    Question q;
    if (!parseQuestion(data.data(), data.size(), kind, q)) {
      puts("invalid");
      continue;
    }
    uint8_t reply[kMaxReply];
    const size_t size =
        makeReply(data.data(), q, Rcode::NxDomain, reply, sizeof(reply));
    printf("%s %u %d ", q.name, unsigned(q.type), int(q.isHostname));
    for (size_t i = 0; i < size; i++) printf("%02x", reply[i]);
    puts("");
  }
  return 0;
}

static int fuzz() {
  std::mt19937 random(1);
  int parsed = 0;
  for (int round = 0; round < 200000; round++) {
    // An exact heap size lets a sanitizer catch any read past the end.
    std::vector<uint8_t> data(random() % 300);
    for (uint8_t& byte : data) {
      byte = random() % 4 ? uint8_t(random() % 64) : uint8_t(random());
    }
    if (data.size() >= 12) {
      data[2] = 1;
      data[4] = 0;
      data[5] = 1;
    }
    Question q;
    memset(&q, 0xFF, sizeof(q));
    if (!parseQuestion(data.data(), data.size(), Message::Query, q)) continue;
    parsed++;
    uint8_t reply[kMaxReply];
    if (q.end > data.size() || !memchr(q.name, 0, sizeof(q.name)) ||
        makeReply(data.data(), q, Rcode::NxDomain, reply, sizeof(reply)) !=
            q.end) {
      puts("bad parse");
      return 1;
    }
  }
  printf("%d\n", parsed);
  return parsed > 1000 ? 0 : 1;
}

int main(int argc, char** argv) {
  const std::string mode = argc > 1 ? argv[1] : "";
  if (mode == "lookup" && argc == 3) return lookup(argv[2]);
  if (mode == "question" && argc == 3) {
    return question(strcmp(argv[2], "query") == 0 ? Message::Query
                                                  : Message::Response);
  }
  if (mode == "fuzz") return fuzz();
  return 2;
}
