# Scanners

One Vigil server scans everything itself, and that stays the default: nothing on this page
is needed to use Vigil. Add **scanners** when one computer is not enough:

- **A network behind a firewall**, such as a plant floor, a lab, a branch office or a guest
  network: a scanner inside it scans it from there and sends back what it found.
- **More capacity**: big scans are split into parts and shared out between the server and
  the scanners, and each takes the next part when it has room.

A scanner is the same `vigil` program, run as `vigil scanner`. It works the way Signalith's
[scanners](https://github.com/jrsamsanchez/Signalith/blob/main/docs/multi-server.md#cluster-servers-and-scanners)
do: you add one from the server's web page with one line that holds a join token, and pick
which networks it scans. Vigil has no shared database to join, so its scanners talk to the
server instead.

## Add a scanner

1. On the server, open **Scanners** and click **Add a scanner**.
2. Check **Address scanners reach this server at**: the server's name or address on your
   network and its port, as the new computer sees it, such as `https://vigil.example.com:8443`.
   The server must listen on the network: start it with `--listen :8443` (or
   `VIGIL_LISTEN=:8443`), not the default `127.0.0.1:8443`.
3. Pick what the new computer runs, **Linux** or **Windows**, and click **Make the line**.
4. Run the line on the new computer. The dialog says when the scanner joined and is ready.

The line holds a **join token** that works **once, for 60 minutes**. Anyone with it can add a
scanner to your server, so don't post it anywhere. The token goes to Vigil on its standard
input, so it never shows in the list of running programs.

### Linux

In a terminal on the new computer. It asks for your sudo password:

```sh
curl -fsSk --proto '=https' --pinnedpubkey 'sha256//<server key>' https://vigil.example.com:8443/download/vigil -o vigil \
  && echo '<SHA-256>  vigil' | sha256sum -c --quiet && chmod +x vigil \
  && echo 'VJ1....' | sudo ./vigil join --service -
```

It downloads Vigil from your server (curl checks it is your server by its key, and
`sha256sum` that the download is the program the server runs), then `vigil join --service`:

1. checks that the computer has systemd, before the token is used;
2. joins the server, and keeps the scanner's key in `/var/lib/vigil-scanner`, readable by
   the service only;
3. installs the program as `/usr/local/bin/vigil`, makes a `vigil` system account with no
   login, and starts the `vigil-scanner` systemd service, which starts with the computer.

The service runs without privileges, with the rest of the system read-only to it: Vigil's
scans are ordinary TCP connections. Its log: `journalctl -u vigil-scanner`.

The server can hand out only its own build: when the server runs Windows, or another
processor, put the Linux `vigil` of the same version on the new computer first (build it
with `GOOS=linux go build ./cmd/vigil`); the dialog then gives the line without the download.

### Windows

In PowerShell opened with **Run as administrator**, on Windows 10 or 11, or Windows Server
2019 or later. The line works in Windows PowerShell 5.1 and PowerShell 7: it downloads
`vigil.exe` from your server, checks its SHA-256, and runs `vigil join --service`, which:

1. joins the server, and keeps the scanner's key in `C:\ProgramData\Vigil\scanner`, readable
   by SYSTEM, Administrators and the service only;
2. installs the program as `C:\Program Files\Vigil\vigil.exe` and starts the **Vigil scanner**
   service (`VigilScanner`), as the built-in Local Service account, set to start with the
   computer and to restart if it stops.

Its log is `scanner.log` in the data folder. No firewall rule is needed: a scanner only
makes outgoing connections.

### Other systems, or without a service

With the `vigil` program on the computer, join it and run the scanner yourself, under the
service manager you use (launchd on macOS, for example):

```sh
echo 'VJ1....' | vigil join -
vigil scanner
```

`vigil join --data FOLDER` and `vigil scanner --data FOLDER` keep the scanner's files
somewhere else (default: `vigil-scanner` in your user's config folder, or
`VIGIL_SCANNER_DATA`). `--name` sets the name the Scanners page shows (default: the
computer's name), and `--jobs N` lets one scanner run up to 16 parts at once.

## Which scanner scans what

Without networks, a scanner **shares** the scans of every network with the server and the
other scanners without networks. Give it **networks** (Scanners > Edit), and it becomes that
**zone's** scanner: addresses inside them are scanned by it only, never by the server.

When a scan starts, Vigil splits its targets:

- An address inside one or more scanners' networks goes to the scanners with the most
  specific of them: with `10.0.0.0/16` on one scanner and `10.0.5.0/24` on another,
  `10.0.5.9` goes to the second. Two scanners with the same network share it.
- Every other address is shared by the scanners without networks and, unless you turn off
  **This server scans too**, the server.
- A host name goes where its first address would. The scanner looks it up again itself, so
  a zone's own DNS is used, and it is still scanned only at addresses inside the scope.
- Shared addresses are cut into parts of about 64 addresses, at most two parts per worker,
  and each worker takes the next part when it has room, so faster ones do more.

With no scanners, a scan is one part run by the server, exactly as before. **Scanned by** on
the scan form can also send a whole scan to one scanner, or to this server.

A scan's page lists its parts: who scanned each, how far it got, and why one failed. A part
waits while its scanners are busy or offline. When a scanner stops answering for 90 seconds,
its running parts go back to the queue for another worker; a part started three times
without finishing fails, and the scan reports what it could not scan. Only the addresses of
parts that finished count when Vigil decides which findings are fixed, so a part that failed
never marks anything fixed.

The Scanners page shows, for each of a zone's networks, whether the scanner has an address
on it (**on its network**) or reaches it **through a router**, where firewalls decide what
it sees. Each scanner's state: **Ready**, **Scanning**, or **Offline** with when it was last
seen.

## How it is kept safe

- **All connections go from the scanner to the server**, over HTTPS to the server's web
  port. Nothing connects to a scanner, so a zone's firewall needs no inbound rule: only let
  the scanner reach the server.
- **The scanner checks it reaches your server.** The join token carries the SHA-256 of the
  server's TLS public key, and the scanner accepts the server only with that key (or with a
  certificate for its name from a CA the computer trusts). When Vigil renews its own
  certificate it keeps the key, so scanners keep working. If you give the server a
  certificate with another key that no trusted CA signed, join the scanners again.
- **Join tokens work once, for 60 minutes**, and the server keeps only their hash. Each
  scanner gets its own random key when it joins, and the server keeps only that key's hash
  too. **Remove** on the Scanners page makes the key useless at once; a removed scanner stops
  and its service is not restarted.
- **The scope is enforced twice**: the server checks every target before it queues a scan,
  and the scanner checks its part against the scope again before it sends a packet.
- **Scanners collect, the server decides.** A scanner finds open ports, identifies software,
  runs the safe checks and, with logins, reads installed packages. It sends that to the
  server, which matches it to vulnerabilities with its own database. Scanners need no
  internet access and keep no results.
- **Logins.** A credentialed scan run by a scanner needs the logins: the server sends them
  with that part only, over the scanner's checked HTTPS connection, and the scanner keeps
  them in memory for the part and never writes or logs them. SSH host keys are the
  scanner's own (`known_hosts` in its data folder), so a login with the **strict** host key
  policy needs the hosts' keys there too. If you'd rather keep a login on the server only,
  pick **This server** under **Scanned by** for those scans.

## Limits

- A scan in progress fails if the server restarts, as before; scanners drop their parts and
  ask for new work.
- The server can serve its own build only: Linux scanners from a Linux server, Windows
  scanners from a Windows server, on the same processor. Otherwise copy the program first.
- `--service` installs on Linux with systemd and on Windows. On macOS and other systems, run
  `vigil scanner` under your own service manager.
- At most 500 scanners per server.
