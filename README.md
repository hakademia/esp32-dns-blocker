# ESP32 DNS Blocker

> A small DNS server for a cheap ESP32 board. It blocks ads, trackers and malicious sites for the devices that use it, with a list of up to 537,388 domains.

A community project developed within **Hakademia**.

**Status:** it runs on an ESP32 DevKit V1 and blocks ads for one computer. It has not been tested with a whole household yet.

## How it works

Before opening a site, a device asks a DNS server for its address. This board answers that question:

1. It hashes the domain name into 5 bytes.
2. It looks for the hash in a sorted list stored in flash, in about 20 steps. It then does the same for each parent domain, so `ads.example.com` is blocked when `example.com` is listed.
3. If the hash is found, it answers "no such domain" and the ad never loads. Otherwise it forwards the question to a real DNS server and passes the answer back.

```
phone ──question──►  ESP32  ──listed?──►  "no such domain"
                       │
                       └──not listed──►  real DNS server  ──►  phone
```

Storing 5 bytes instead of the full name is what makes the list fit. Two names can share a hash, but there are about 1.1 trillion possible values: with a full list, a name that is not listed has about a 1 in 2 million chance of being blocked by mistake.

## Requirements

- An ESP32 board with 4 MB of flash, such as an ESP32 DevKit V1
- A USB data cable, and the [CH340 driver](https://www.wch-ic.com/downloads/CH341SER_EXE.html) on Windows if the board uses that chip
- 2.4 GHz Wi-Fi
- Python 3.10+

## Installation

```bash
# 1. Get the project
git clone https://github.com/hakademia/esp32-dns-blocker.git
cd esp32-dns-blocker
pip install platformio

# 2. Build the domain list
python tools/build_blocklist.py
```

3. Copy `include/secrets.example.h` to `include/secrets.h` and write your Wi-Fi name and password in it. Git ignores this file.

```bash
# 4. Send the program, then the list
pio run -t upload
pio run -t uploadlist

# 5. Read the address of the board
pio device monitor
```

If the upload cannot connect, hold the **BOOT** button while it tries.

## Usage

1. In your router, reserve a fixed address for the board.
2. Set that address as the DNS server of **one** device and browse for a while.
3. When it works well, set it as the DNS server in the router to cover every device.

Open the address of the board in a browser to see how many queries were blocked. The board shows totals only and keeps no history of the domains people visit. That page has no password.

**If the board is off, devices that use it cannot open sites.** Do not add a normal DNS server as a second choice, because devices would use it to get around the blocker. To go back, restore the old DNS setting.

### Change the list

The default list combines two lists by [HaGeZi](https://github.com/hagezi/dns-blocklists): Multi Pro++ (ads and trackers) and a medium threat list (malware and phishing). They are downloaded when you build and are not part of this repository.

```bash
# Use other lists: files or https URLs, repeated as needed
python tools/build_blocklist.py --source my-list.txt --source https://example.com/list.txt
```

If a site stops working, add its domain to `allowlist.txt`. After any change, build the list again and run `pio run -t uploadlist`.

## Limits

- It cannot block ads served from the same domain as the content, such as YouTube ads.
- Devices or browsers that use their own encrypted DNS (DNS over HTTPS) skip the board.
- If your router also announces an IPv6 DNS server, devices may use it and skip the board.
- It answers over UDP only, not TCP. A few very large DNS answers will not work.
- Updates go through USB: the list takes the space Wi-Fi updates would need.

## Tests

```bash
python -m unittest discover tests
```

They need a C++ compiler. They run the board's own lookup and DNS code on your computer and check that it agrees with the Python tool.

## Project layout

| Path | Role |
|---|---|
| `tools/build_blocklist.py` | Downloads, hashes and sorts the domains |
| `lib/dnsblock/` | Domain lookup and DNS messages, in plain C++ |
| `src/main.cpp` | Wi-Fi, forwarding and the statistics page |
| `include/config.h` | Board name and DNS servers to forward to |
| `partitions.csv` | How the 4 MB of flash are divided |

## Project credits

**Original creator:** [@AaronDAmin](https://github.com/AaronDAmin) (Aaron Vyaleveka)  
**Maintained by:** [Project maintainers](AUTHORS.md)  
**Community:** [Hakademia](https://github.com/hakademia)

## Contributing

Contributions are welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening an issue or pull request.

## License

This project is licensed under the [MIT License](LICENSE).
