# Simple SOCKS5 Proxy (Node.js)

This is a minimal SOCKS5 proxy server with username/password authentication built using Node.js and the `net` module.

## Features
- Accepts incoming client connections
- Supports username/password authentication
- Tunnels TCP traffic to destination
- Logs source, destination, and connection status
- Configurable listening port via environment variable

## Run Locally

```bash
# Clone the repo
git clone https://github.com/dinithiZ/socks5-proxy.git
cd socks5-proxy

# Run
node index.js
