#include "config.h"

VMWCHAR attachment_path[128] = {0};

/* Example path on the phone's removable storage. */
vm_ascii_to_ucs2(attachment_path, sizeof(attachment_path),
                 "E:\\notes.txt");

/* `smtp_tls_io` must already be initialized and connected using BearSSL. */
int result = send_email_with_attachment(
    &smtp_tls_io,
    SMTP_USERNAME,
    SMTP_PASSWORD,
    MAIL_FROM,
    MAIL_TO,
    "File from Nokia",
    "Please see the attached file.",
    attachment_path,
    "notes.txt");

if (result == 0) {
    /* Show “Email sent” in the app. */
} else {
    /* Show an SMTP/network error. */
}