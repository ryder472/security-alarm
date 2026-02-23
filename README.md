# security-alarm

A standalone Go application that retrieves CVE (Common Vulnerabilities and Exposures)
information for installed packages, detects which ones are vulnerable, and sends
notifications via webhook.

## Supported package managers

| Package manager | Platforms             |
|-----------------|-----------------------|
| `apt`           | Debian, Ubuntu        |
| `brew`          | macOS (Homebrew)      |

CVE data is sourced from the [OSV API](https://osv.dev) (free, no API key required).

## Usage

### 1. Initialise (first run)

Run `init` once to detect the OS and package manager and create the settings file
at `~/.config/security-alarm/config.json`.

```
security-alarm init
```

The command will prompt for an optional webhook URL that receives notifications
when vulnerabilities are found.

### 2. Detect vulnerabilities

Run `detection` on every subsequent execution to check installed packages for
known CVEs and send webhook notifications.

```
security-alarm detection
```

### Webhook payload

The webhook receives a JSON POST request with the following shape:

```json
{
  "vulnerabilities": [
    {
      "package_name": "openssl",
      "package_version": "1.1.1f-1ubuntu2.22",
      "cve_id": "GHSA-xxxx-xxxx-xxxx",
      "summary": "OpenSSL: description of the vulnerability"
    }
  ]
}
```

## Development

This project ships with a [Dev Container](https://containers.dev) configuration
for VS Code (see `.devcontainer/devcontainer.json`).

### Build

```
go build -o security-alarm .
```

### Test

```
go test ./...
```