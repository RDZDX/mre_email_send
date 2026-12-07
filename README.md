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

## Download

 - Application file - (Gui version) "[mre_email_send.vxp](https://rdzdx.github.io/mre_email_send/mre_email_send.vxp)". On starting application create config file "mre_email_send.txt" it is nessesary fill with Yours email connection data.
 - For using with Nokia mobile phone, app must be signed with IMSI (your SIM card) code. https://vxpatch.luxferre.top/

![alt text](https://rdzdx.github.io/mre_email_send/picture.jpg)

![alt text](https://rdzdx.github.io/mre_email_send/picture1.jpg)

## License

MIT. The BearSSL dependency and MRE sample retain their respective licenses; see their upstream repositories.
