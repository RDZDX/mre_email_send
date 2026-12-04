# MRE SMTP email sender (Nokia 225 / MRE 3.0)

A small MRE 3.0 application example that sends one plain-text email over SMTP using implicit TLS (port 465) and BearSSL. It adapts the socket/TLS pattern from [RDZDX/mre_https_get_gz, `no_cert_check`](https://github.com/RDZDX/mre_https_get_gz/tree/no_cert_check) and the SMTP command sequence concept from [xreef/EMailSender](https://github.com/xreef/EMailSender). The Arduino library itself is not used: it targets Arduino networking APIs, not MRE.

## Security warning

This example intentionally disables **certificate verification**, as requested. TLS still encrypts the connection, but the phone cannot authenticate the SMTP server, so a network attacker could impersonate it and capture the SMTP credentials. Use only for controlled testing. Prefer enabling certificate validation before using real credentials.

Never commit your real SMTP password. The checked-in `main/config.h` contains placeholders; replace them only in your local working copy. A provider app-password or a dedicated low-privilege SMTP credential is preferable to your account password.

## What it does

- Connects to the configured SMTP server over implicit TLS (port 465).
- Uses `AUTH LOGIN`, sends a single configured plain-text email, then quits.
- The left softkey starts the send operation; the right softkey exits.
- Does **not** implement STARTTLS/port 587, attachments, recipient entry, or certificate validation.

## Provider settings

Use your provider's SMTP hostname and an app-specific password. `smtp.gmail.com:465` is an example endpoint; providers may require account settings or app passwords to be enabled. Set a valid sender address and a recipient you control.

## License

MIT. The BearSSL dependency and MRE sample retain their respective licenses; see their upstream repositories.
