// DNS blocker for the ESP32: answers "no such domain" for listed domains and
// forwards every other query to a real DNS server.

#include <Arduino.h>
#include <WebServer.h>
#include <WiFi.h>
#include <esp_partition.h>
#include <lwip/sockets.h>

#include <atomic>

#include "config.h"
#include "dnsblock.h"

#if __has_include("secrets.h")
#include "secrets.h"
#else
#error "Copy include/secrets.example.h to include/secrets.h and fill it in"
#endif

using dnsblock::Message;
using dnsblock::Question;
using dnsblock::Rcode;
using dnsblock::Verdict;

namespace {

constexpr uint16_t kDnsPort = 53;
constexpr size_t kMaxMessage = 1500;
constexpr size_t kMaxPending = 64;
constexpr uint32_t kUpstreamTimeoutMs = 2000;

// A query sent to an upstream server, waiting for its answer.
struct Pending {
  bool used;
  uint8_t upstream;
  uint16_t upstreamId;
  uint16_t clientId;
  uint16_t type;
  uint64_t nameHash;
  uint32_t sentAt;
  sockaddr_in client;
};

dnsblock::Blocklist blocklist;
bool blocklistReady = false;

WebServer web(80);

std::atomic<uint32_t> queryCount{0};
std::atomic<uint32_t> blockedCount{0};
std::atomic<uint32_t> failedCount{0};

// Only the DNS task uses these.
Pending pending[kMaxPending];
uint8_t buffer[kMaxMessage];
int serverSocket = -1;
int upstreamSockets[2] = {-1, -1};
uint8_t activeUpstream = 0;

uint64_t hashName(const Question& question) {
  return dnsblock::hashDomain(question.name, strlen(question.name));
}

bool openBlocklist() {
  const esp_partition_t* partition = esp_partition_find_first(
      static_cast<esp_partition_type_t>(0x40),
      static_cast<esp_partition_subtype_t>(0), "blocklist");
  if (partition == nullptr) return false;
  const void* data = nullptr;
  spi_flash_mmap_handle_t handle;
  // The list stays in flash: mapping it uses no RAM.
  if (esp_partition_mmap(partition, 0, partition->size, SPI_FLASH_MMAP_DATA,
                         &data, &handle) != ESP_OK) {
    return false;
  }
  return blocklist.open(static_cast<const uint8_t*>(data), partition->size);
}

int openUpstream(const char* address) {
  sockaddr_in upstream = {};
  upstream.sin_family = AF_INET;
  upstream.sin_port = htons(kDnsPort);
  upstream.sin_addr.s_addr = inet_addr(address);
  const int fd = socket(AF_INET, SOCK_DGRAM, 0);
  // Once connected, the socket ignores packets from any other address.
  if (fd >= 0 && connect(fd, reinterpret_cast<sockaddr*>(&upstream),
                         sizeof(upstream)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

bool openSockets() {
  sockaddr_in local = {};
  local.sin_family = AF_INET;
  local.sin_port = htons(kDnsPort);
  local.sin_addr.s_addr = htonl(INADDR_ANY);
  serverSocket = socket(AF_INET, SOCK_DGRAM, 0);
  if (serverSocket < 0 || bind(serverSocket, reinterpret_cast<sockaddr*>(&local),
                               sizeof(local)) != 0) {
    return false;
  }
  upstreamSockets[0] = openUpstream(UPSTREAM_DNS_1);
  upstreamSockets[1] = openUpstream(UPSTREAM_DNS_2);
  return upstreamSockets[0] >= 0 && upstreamSockets[1] >= 0;
}

void sendToClient(const uint8_t* data, size_t size, const sockaddr_in& client) {
  sendto(serverSocket, data, size, 0,
         reinterpret_cast<const sockaddr*>(&client), sizeof(client));
}

void replyWithout(const Question& question, Rcode rcode,
                  const sockaddr_in& client) {
  uint8_t reply[dnsblock::kMaxReply];
  const size_t size =
      dnsblock::makeReply(buffer, question, rcode, reply, sizeof(reply));
  if (size > 0) sendToClient(reply, size, client);
}

Pending* findFreeSlot() {
  for (Pending& slot : pending) {
    if (!slot.used) return &slot;
  }
  return nullptr;
}

Pending* findPending(uint8_t upstream, uint16_t id) {
  for (Pending& slot : pending) {
    if (slot.used && slot.upstream == upstream && slot.upstreamId == id) {
      return &slot;
    }
  }
  return nullptr;
}

void expirePending() {
  const uint32_t now = millis();
  for (Pending& slot : pending) {
    if (!slot.used || now - slot.sentAt < kUpstreamTimeoutMs) continue;
    slot.used = false;
    failedCount++;
    // The client will ask again, and the other server will get that query.
    if (slot.upstream == activeUpstream) activeUpstream ^= 1;
  }
}

void handleClient() {
  sockaddr_in client = {};
  socklen_t clientSize = sizeof(client);
  const int size = recvfrom(serverSocket, buffer, sizeof(buffer), MSG_DONTWAIT,
                            reinterpret_cast<sockaddr*>(&client), &clientSize);
  static Question question;
  if (size <= 0 ||
      !dnsblock::parseQuestion(buffer, size, Message::Query, question)) {
    return;
  }
  queryCount++;

  if (blocklistReady && question.isHostname &&
      blocklist.lookup(question.name) == Verdict::Blocked) {
    blockedCount++;
    replyWithout(question, Rcode::NxDomain, client);
    return;
  }

  Pending* slot = findFreeSlot();
  if (slot == nullptr) {
    failedCount++;
    replyWithout(question, Rcode::ServFail, client);
    return;
  }

  // A fresh random id makes forged answers hard to slip in.
  uint16_t id;
  do {
    id = uint16_t(esp_random());
  } while (findPending(activeUpstream, id) != nullptr);
  const uint16_t clientId = uint16_t(buffer[0] << 8 | buffer[1]);
  buffer[0] = id >> 8;
  buffer[1] = id & 0xFF;
  if (send(upstreamSockets[activeUpstream], buffer, size, 0) != size) {
    buffer[0] = clientId >> 8;
    buffer[1] = clientId & 0xFF;
    failedCount++;
    replyWithout(question, Rcode::ServFail, client);
    return;
  }
  *slot = {true,          activeUpstream,     id,       clientId,
           question.type, hashName(question), millis(), client};
}

void handleUpstream(uint8_t upstream) {
  const int size =
      recv(upstreamSockets[upstream], buffer, sizeof(buffer), MSG_DONTWAIT);
  static Question question;
  if (size <= 0 ||
      !dnsblock::parseQuestion(buffer, size, Message::Response, question)) {
    return;
  }
  Pending* slot = findPending(upstream, uint16_t(buffer[0] << 8 | buffer[1]));
  if (slot == nullptr || slot->type != question.type ||
      slot->nameHash != hashName(question)) {
    return;
  }
  buffer[0] = slot->clientId >> 8;
  buffer[1] = slot->clientId & 0xFF;
  slot->used = false;
  sendToClient(buffer, size, slot->client);
}

void dnsTask(void*) {
  const int highest =
      max(serverSocket, max(upstreamSockets[0], upstreamSockets[1]));
  while (true) {
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(serverSocket, &readable);
    FD_SET(upstreamSockets[0], &readable);
    FD_SET(upstreamSockets[1], &readable);
    timeval timeout = {0, 250000};
    const int ready = select(highest + 1, &readable, nullptr, nullptr, &timeout);
    if (ready > 0) {
      for (uint8_t i = 0; i < 2; i++) {
        if (FD_ISSET(upstreamSockets[i], &readable)) handleUpstream(i);
      }
      if (FD_ISSET(serverSocket, &readable)) handleClient();
    } else if (ready < 0) {
      delay(10);
    }
    expirePending();
  }
}

// Shows totals only: the board keeps no history of the domains people visit.
void handleStats() {
  const uint32_t queries = queryCount;
  const uint32_t blocked = blockedCount;
  const uint32_t minutes = millis() / 60000;
  char page[900];
  snprintf(page, sizeof(page),
           "<!doctype html><html lang=en><meta charset=utf-8>"
           "<meta name=viewport content='width=device-width'>"
           "<meta http-equiv=refresh content=5><title>DNS blocker</title>"
           "<style>body{font:18px system-ui;max-width:26em;margin:2em auto;"
           "padding:0 1em}td{padding:.3em 1em .3em 0}</style>"
           "<h1>DNS blocker</h1><p>%s</p><table>"
           "<tr><td>Domains in the list<td>%u"
           "<tr><td>Queries<td>%u<tr><td>Blocked<td>%u (%.1f%%)"
           "<tr><td>Failed<td>%u<tr><td>Uptime<td>%u h %02u min"
           "<tr><td>Free memory<td>%u KB</table></html>",
           blocklistReady ? "Blocking is on."
                          : "No valid list on the board: nothing is blocked.",
           unsigned(blocklist.blockedCount()), unsigned(queries),
           unsigned(blocked), queries ? 100.0 * blocked / queries : 0.0,
           unsigned(failedCount.load()), unsigned(minutes / 60),
           unsigned(minutes % 60), unsigned(ESP.getFreeHeap() / 1024));
  web.send(200, "text/html", page);
}

}  // namespace

void setup() {
  Serial.begin(115200);
  blocklistReady = openBlocklist();
  if (blocklistReady) {
    Serial.printf("Blocklist: %u domains\n",
                  unsigned(blocklist.blockedCount()));
  } else {
    Serial.println("No valid blocklist: run pio run -t uploadlist");
  }

  WiFi.mode(WIFI_STA);
  WiFi.setHostname(DEVICE_HOSTNAME);
  WiFi.setSleep(false);  // faster answers
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("Connecting to Wi-Fi");
  const uint32_t startedAt = millis();
  while (WiFi.status() != WL_CONNECTED) {
    if (millis() - startedAt > 30000) {
      Serial.println("\nNo Wi-Fi. Check include/secrets.h. Restarting.");
      ESP.restart();
    }
    delay(500);
    Serial.print('.');
  }
  Serial.printf("\nDNS server and statistics: %s\n",
                WiFi.localIP().toString().c_str());

  if (!openSockets()) {
    Serial.println("Cannot open the DNS sockets. Restarting.");
    delay(1000);
    ESP.restart();
  }
  xTaskCreatePinnedToCore(dnsTask, "dns", 6144, nullptr, 2, nullptr, 1);

  web.on("/", handleStats);
  web.begin();
}

void loop() {
  web.handleClient();
  delay(5);
}
