#pragma once

// Name of the board on the network.
#define DEVICE_HOSTNAME "dns-blocker"

// DNS servers that answer the queries we do not block.
// The board switches to the other one when a server stops answering.
#define UPSTREAM_DNS_1 "9.9.9.9"
#define UPSTREAM_DNS_2 "1.1.1.1"
