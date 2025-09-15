# Reflection

During this project, I learned the minimal parts of the SOCKS5 protocol needed for a working proxy: the initial handshake, method selection, username/password authentication (RFC1929), and the CONNECT request for TCP tunneling. Understanding how to parse the protocol bytes and handle different stages of the connection was a key learning experience.

Debugging was done step by step. I added detailed logs for each stage—client connection, authentication success or failure, requested destination, and tunnel establishment. Testing with `curl.exe` allowed me to verify that traffic was properly forwarded and that authentication worked as expected.

 
