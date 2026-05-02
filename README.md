# WMTP Example Implementation

A PHP example implementation of the [Web Mail Transfer Protocol](https://github.com/WebMailTransferProtocol/RFC).

## What is WMTP?

WMTP is a federated email protocol built on top of HTTP. Each server exposes a small set of endpoints; servers talk to each other directly to deliver messages. Think of it as email, but the transport layer is plain HTTPS.

## This Implementation

A minimal implementation of the protocol, bundled with a webmail UI for convenience. The goal is maximum compatibility: the code runs on shared hosting without composer, without a framework, and without touching the server configuration. It targets PHP 5.5+ and uses no external PHP libraries.

The frontend uses [PureCSS](https://purecss.io/) and two Google Fonts loaded from CDN. Everything else — templating, cryptography, UUID generation — is implemented in vanilla JS and PHP.

This implementation was vibecoded. It works, but surely contain bugs. Bug reports and patches are welcome.

## Requirements

**PHP extensions** (most hosts have these enabled by default):

| Extension | Purpose |
|---|---|
| `pdo` | Database abstraction |
| `pdo_sqlite` **or** `pdo_mysql` | Your chosen database driver |
| `curl` | Outbound delivery requests |
| `hash` | HMAC signing |
| `json` | JSON encode/decode |
| `session` | Login sessions |

**Database:** SQLite or MySQL.

## Installation

1. Create a `wmtp/` directory on your web server.
2. Upload `index.php` and `wmail.php` into it.
3. Open `https://your-server.example.org/wmtp/wmail.php` in a browser.
4. The installation wizard runs automatically and writes `config.php`.

That's it.

**Recommended:** set up a cron job to drain the outgoing queue:

```
*/5 * * * * curl -sL "https://your-server.example.org/wmtp/?action=cron"
```

Without it, messages are still delivered — the queue drains on each page load — but delivery may lag during periods of inactivity.

## Contributing

Patches for bugs are welcome. Open a pull request with a clear description of what was broken and how the fix addresses it.
