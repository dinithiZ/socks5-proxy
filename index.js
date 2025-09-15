// index.js
// Minimal SOCKS5 proxy (CONNECT) with username/password auth.
// Uses only Node standard library (net).

const net = require('net');

const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 1080;
const USERNAME = process.env.USERNAME || 'user';
const PASSWORD = process.env.PASSWORD || 'pass';

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}

const server = net.createServer((clientSocket) => {
  const clientAddr = `${clientSocket.remoteAddress}:${clientSocket.remotePort}`;
  log('Client connected:', clientAddr);

  // We'll implement a small state machine to process:
  // 1) greeting -> choose auth method (username/password)
  // 2) username/password auth (RFC 1929)
  // 3) request (CONNECT) -> parse dest -> connect -> pipe
  let stage = 0; // 0 = greeting, 1 = auth, 2 = request, 3 = tunneling

  let buffered = Buffer.alloc(0);

  function sendReply(buf) {
    clientSocket.write(buf);
  }

  function closeClient(reason) {
    log('Closing client', clientAddr, reason || '');
    try { clientSocket.end(); } catch (e) {}
  }

  clientSocket.on('data', (chunk) => {
    buffered = Buffer.concat([buffered, chunk]);

    // Stage 0: Greeting
    if (stage === 0) {
      if (buffered.length < 2) return; // wait for more
      const ver = buffered[0];
      const nmethods = buffered[1];
      const needLen = 2 + nmethods;
      if (buffered.length < needLen) return; // wait
      const methods = buffered.slice(2, needLen);
      // We require username/password method: 0x02
      const USERPASS = 0x02;
      const methodChosen = methods.includes(USERPASS) ? USERPASS : 0xFF;
      // Reply: VER=0x05 METHOD=methodChosen
      sendReply(Buffer.from([0x05, methodChosen]));
      if (methodChosen === USERPASS) {
        stage = 1;
        buffered = buffered.slice(needLen);
      } else {
        log('No supported auth method from', clientAddr);
        closeClient('no acceptable method');
      }
    }

    // Stage 1: Username/Password auth (RFC1929)
    if (stage === 1) {
      // username/password auth packet structure:
      // VER(1) = 0x01, ULEN(1), UNAME(ULEN), PLEN(1), PASSWD(PLEN)
      if (buffered.length < 2) return;
      const ver = buffered[0];
      if (ver !== 0x01) {
        log('Bad auth version from', clientAddr, ver);
        closeClient('bad auth version');
        return;
      }
      const ulen = buffered[1];
      const needLen = 2 + ulen + 1; // +1 for plen; but need to ensure we have plen first
      if (buffered.length < needLen) return; // wait for more
      const plen = buffered[2 + ulen];
      const total = 2 + ulen + 1 + plen;
      if (buffered.length < total) return; // wait
      const uname = buffered.slice(2, 2 + ulen).toString();
      const passwd = buffered.slice(3 + ulen, 3 + ulen + plen).toString();

      // remove parsed
      buffered = buffered.slice(total);

      if (uname === USERNAME && passwd === PASSWORD) {
        // success: VER=0x01 STATUS=0x00
        sendReply(Buffer.from([0x01, 0x00]));
        stage = 2;
        log('Auth success for', clientAddr, uname);
      } else {
        sendReply(Buffer.from([0x01, 0x01])); // failure
        log('Auth failure for', clientAddr, uname);
        closeClient('auth failed');
      }
    }

    // Stage 2: Request (CONNECT)
    if (stage === 2) {
      // Request structure:
      // VER(1)=0x05, CMD(1)=0x01 for CONNECT, RSV(1)=0x00, ATYP(1), DST.ADDR, DST.PORT(2)
      if (buffered.length < 4) return;
      const ver = buffered[0];
      const cmd = buffered[1];
      const rsv = buffered[2];
      const atyp = buffered[3];
      if (ver !== 0x05) {
        log('Bad request ver from', clientAddr, ver);
        closeClient('bad request version');
        return;
      }
      if (cmd !== 0x01) { // only support CONNECT
        // reply: VER=0x05, REP=0x07 (Command not supported)
        sendReply(Buffer.from([0x05, 0x07, 0x00, 0x01, 0,0,0,0, 0,0]));
        closeClient('unsupported cmd');
        return;
      }

      let addr = null;
      let port = null;
      let addrLen = 0;

      if (atyp === 0x01) {
        // IPv4, 4 bytes
        addrLen = 4;
        if (buffered.length < 4 + 4 + 2) return;
        addr = Array.from(buffered.slice(4, 8)).join('.');
        port = buffered.readUInt16BE(8);
        buffered = buffered.slice(10);
      } else if (atyp === 0x03) {
        // Domain name: first byte is length
        if (buffered.length < 5) return; // need at least length byte
        const dlen = buffered[4];
        if (buffered.length < 5 + dlen + 2) return;
        addr = buffered.slice(5, 5 + dlen).toString();
        port = buffered.readUInt16BE(5 + dlen);
        buffered = buffered.slice(5 + dlen + 2);
      } else if (atyp === 0x04) {
        // IPv6 (not implemented)
        sendReply(Buffer.from([0x05, 0x08, 0x00, 0x01, 0,0,0,0, 0,0]));
        closeClient('ipv6 not supported');
        return;
      } else {
        sendReply(Buffer.from([0x05, 0x08, 0x00, 0x01, 0,0,0,0, 0,0]));
        closeClient('unknown atyp');
        return;
      }

      log(`Request: ${clientAddr} -> ${addr}:${port}`);

      // Try to connect to destination
      const remote = net.createConnection({ host: addr, port: port }, () => {
        // Success reply: VER=0x05, REP=0x00, RSV=0x00, ATYP=0x01, BND.ADDR, BND.PORT
        // We'll return a dummy IPv4 0.0.0.0 and port 0 (common for simple proxies)
        const resp = Buffer.from([0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0]);
        sendReply(resp);
        stage = 3;
        log(`Tunnelling established: ${clientAddr} <-> ${addr}:${port}`);

        // Pipe data both ways
        clientSocket.pipe(remote);
        remote.pipe(clientSocket);
      });

      remote.on('error', (err) => {
        log('Remote connect error to', `${addr}:${port}`, err.message);
        // REP codes: 0x05 general failure
        const resp = Buffer.from([0x05, 0x05, 0x00, 0x01, 0,0,0,0, 0,0]);
        try { sendReply(resp); } catch(e){}
        closeClient('remote error');
      });

      // When remote or client closes, ensure the other side is closed.
      remote.on('end', () => {
        try { clientSocket.end(); } catch(e) {}
      });
      clientSocket.on('end', () => {
        try { remote.end(); } catch(e) {}
      });

      // No further parsing of buffered data here (we switch to streaming).
    }
  });

  clientSocket.on('error', (err) => {
    log('Client socket error', clientAddr, err.message);
  });

  clientSocket.on('close', () => {
    log('Client disconnected:', clientAddr);
  });

});

server.on('error', (err) => {
  console.error('Server error', err);
});

server.listen(PORT, () => {
  log(`SOCKS5 proxy listening on 0.0.0.0:${PORT}`);
  log(`Auth credentials: ${USERNAME} / ${PASSWORD}`);
});
