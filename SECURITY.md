# Security policy

Vigil is a security tool, so reports of weaknesses in it are very welcome.

## Reporting a vulnerability

Please report it privately, not in a public issue:

- On GitHub, open the repository's **Security** tab and choose
  **Report a vulnerability**
  ([direct link](https://github.com/jrsamsanchez/vigil/security/advisories/new)).

Say what you found, which version or commit, and how to reproduce it.

| Step | Target |
| --- | --- |
| A first answer, saying whether we can reproduce it | Within 7 days |
| A fix for a high or critical problem | Within 30 days of confirming it |
| A published GitHub security advisory, with a CVE when it applies | When the fix is released |
| Public disclosure | When the fix is out, or 90 days after the report, whichever is first, unless we agree another date with you |

Please test only against your own install and networks you are authorized to scan.

## Supported versions

Security fixes go to the `main` branch and to the latest release.

## Scope of the scanner itself

Vigil must never scan outside the scope file, change anything on a target, or send
anything about your network to a third party. A way to make it do any of those is a
security bug: please report it as above.
