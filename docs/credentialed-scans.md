# Credentialed scans

From the network, a scan sees only what each port shows. A version in a banner, such as
`OpenSSH 8.9p1 Ubuntu-3ubuntu0.10`, can't say whether the distribution has already fixed a
CVE without changing the version, so those findings are marked **Version only**. Signed in,
Vigil reads the installed packages and updates and settles it.

Vigil installs nothing on the hosts. It signs in, runs a fixed list of read-only commands,
and signs out.

| System | How | What it runs |
| --- | --- | --- |
| Debian, Ubuntu | SSH | `uname`, `cat /etc/os-release`, `dpkg-query -W` |
| Red Hat, AlmaLinux, Rocky Linux, Fedora | SSH | `uname`, `cat /etc/os-release`, `rpm -qa` |
| Alpine | SSH | `uname`, `cat /etc/os-release`, `cat /lib/apk/db/installed` |
| macOS | SSH | `sw_vers`, `brew list --versions` when Homebrew is there |
| Windows 10, 11, Server 2016 to 2025 | WinRM over HTTPS (5986) | One read-only PowerShell script: OS version, build and UBR, `Get-HotFix`, installed programs from the registry |

The commands are constants in the code: nothing you type reaches a command line.

## What it finds

Each package is matched to its distribution's own advisories (from [OSV.dev](https://osv.dev)),
the same way Signalith does: a CVE is reported only when the installed version is older
than the version the distribution fixed it in, compared the way `dpkg`, `rpm` or `apk` do.
A CVE with no fix yet is not reported, since no update would fix it. Windows builds are
matched to Microsoft's security updates. These findings are marked **Package**.

Once a host's packages are matched, its **Version only** findings that the package data
shows as fixed are dropped. macOS packages are listed but not matched yet: there is no
public advisory feed for them.

## Adding a login

Open **Logins**, add a login and pick it when you start a scan. Vigil tries each picked
login on every host with that login's port open (SSH 22, WinRM 5986); the first that signs
in is used.

- **Linux and macOS:** make a plain account with no `sudo`, `wheel` or `adm` membership,
  and give Vigil an SSH key for it. Put the Vigil server's address in `from=` in
  `authorized_keys`. A password works but is sent to every host scanned with that login, so
  a host that is not what it seems could keep it. Prefer a key.
- **Windows:** turn on WinRM over HTTPS (port 5986) with a certificate, and use an account
  that may read the registry and the list of installed updates. Vigil signs in with NTLM, or
  Basic only when the server's certificate is verified.

The first time Vigil signs in to a host over SSH, it keeps the host's key in `known_hosts`
in the data folder, and refuses to sign in if the key later changes.

## How the logins are kept

- Keys, passphrases and passwords are encrypted with AES-256-GCM, each bound to its login,
  with a key kept in `master.key` in the data folder (or the file `VIGIL_MASTER_KEY_FILE`
  names). Keep that folder private and backed up: the logins are only as safe as it is.
- Secrets are never sent back to the browser, written to a log or put in results. Editing a
  login keeps the saved secret unless you enter a new one.
- A login that a waiting or running scan uses cannot be removed.
