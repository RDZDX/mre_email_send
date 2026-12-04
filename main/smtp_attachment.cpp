#include "vmio.h"
#include "vmchset.h"
#include "bearssl.h"
#include <stdio.h>
#include <string.h>

/*
 * Assumes:
 * - TLS is already established over SMTP port 465.
 * - io points to the initialized BearSSL stream.
 * - The MRE SDK file API uses vm_file_open/read/close as in your sample.
 *
 * Review the vm_file_read return convention for your SDK version.
 */

static int smtp_write(br_sslio_context *io, const char *text) {
    return br_sslio_write_all(io, text, strlen(text)) < 0 ? -1 : 0;
}

static int smtp_read_line(br_sslio_context *io, char *line, size_t capacity) {
    size_t pos = 0;
    char c;

    while (pos + 1 < capacity) {
        if (br_sslio_read(io, &c, 1) <= 0) return -1;
        if (c == '\n') break;
        if (c != '\r') line[pos++] = c;
    }

    line[pos] = '\0';
    return (int)pos;
}

/* Reads a complete possibly-multiline SMTP response and returns its code. */
static int smtp_read_response(br_sslio_context *io) {
    char line[256];
    int code = -1;

    do {
        if (smtp_read_line(io, line, sizeof(line)) < 3) return -1;

        if (line[0] < '0' || line[0] > '9' ||
            line[1] < '0' || line[1] > '9' ||
            line[2] < '0' || line[2] > '9') {
            return -1;
        }

        code = (line[0] - '0') * 100 +
               (line[1] - '0') * 10 +
               (line[2] - '0');

        /* SMTP multiline replies use "250-" until the final "250 " line. */
    } while (line[3] == '-');

    return code;
}

static int smtp_expect(br_sslio_context *io, int expected_code) {
    return smtp_read_response(io) == expected_code ? 0 : -1;
}

static void base64_encode(const unsigned char *src, size_t len, char *dst) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    size_t i = 0, o = 0;

    while (i < len) {
        unsigned a = src[i++];
        unsigned b = (i < len) ? src[i++] : 0;
        unsigned c = (i < len) ? src[i++] : 0;

        dst[o++] = alphabet[a >> 2];
        dst[o++] = alphabet[((a & 3) << 4) | (b >> 4)];
        dst[o++] = (i - 1 < len) ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
        dst[o++] = (i < len + 1) ? alphabet[c & 63] : '=';
    }

    dst[o] = '\0';
}

/*
 * Base64-encodes a file in 57-byte blocks.
 * 57 bytes produce exactly 76 Base64 characters, the usual MIME line length.
 */
static int smtp_send_file_base64(br_sslio_context *io, VMWSTR path) {
    VMFILE file = vm_file_open(path, MODE_READ, TRUE);
    if (file < 0) return -1;

    unsigned char input[57];
    char encoded[80];

    for (;;) {
        VMUINT got = 0;

        while (got < sizeof(input)) {
            VMUINT count = 0;
            vm_file_read(file, input + got, sizeof(input) - got, &count);
            if (count == 0) break;
            got += count;
        }

        if (got == 0) break;

        base64_encode(input, got, encoded);

        if (smtp_write(io, encoded) < 0 ||
            smtp_write(io, "\r\n") < 0) {
            vm_file_close(file);
            return -1;
        }

        if (got < sizeof(input)) break; /* final partial block */
    }

    vm_file_close(file);
    return 0;
}

/*
 * Send one plain-text email with one attachment.
 * Replace the example values with your settings; never commit real passwords.
 */
int send_email_with_attachment(
    br_sslio_context *io,
    const char *username,
    const char *app_password,
    const char *from,
    const char *to,
    const char *subject,
    const char *body,
    VMWSTR attachment_path,
    const char *attachment_filename)
{
    char command[512];
    char auth64[256];
    const char *boundary = "----MREMailBoundary7MA4YWxk";

    /* Server greeting, EHLO */
    if (smtp_expect(io, 220) < 0) return -1;
    if (smtp_write(io, "EHLO nokia-mre\r\n") < 0 ||
        smtp_expect(io, 250) < 0) return -1;

    /* AUTH LOGIN */
    if (smtp_write(io, "AUTH LOGIN\r\n") < 0 ||
        smtp_expect(io, 334) < 0) return -1;

    base64_encode((const unsigned char *)username, strlen(username), auth64);
    snprintf(command, sizeof(command), "%s\r\n", auth64);
    if (smtp_write(io, command) < 0 || smtp_expect(io, 334) < 0) return -1;

    base64_encode((const unsigned char *)app_password,
                  strlen(app_password), auth64);
    snprintf(command, sizeof(command), "%s\r\n", auth64);
    if (smtp_write(io, command) < 0 || smtp_expect(io, 235) < 0) return -1;

    /* Envelope */
    snprintf(command, sizeof(command), "MAIL FROM:<%s>\r\n", from);
    if (smtp_write(io, command) < 0 || smtp_expect(io, 250) < 0) return -1;

    snprintf(command, sizeof(command), "RCPT TO:<%s>\r\n", to);
    if (smtp_write(io, command) < 0) return -1;
    {
        int rc = smtp_read_response(io);
        if (rc != 250 && rc != 251) return -1;
    }

    if (smtp_write(io, "DATA\r\n") < 0 || smtp_expect(io, 354) < 0) return -1;

    /* Message headers and text part */
    snprintf(command, sizeof(command),
        "From: <%s>\r\n"
        "To: <%s>\r\n"
        "Subject: %s\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"%s\"\r\n"
        "\r\n"
        "--%s\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "Content-Transfer-Encoding: 8bit\r\n"
        "\r\n"
        "%s\r\n"
        "--%s\r\n"
        "Content-Type: application/octet-stream; name=\"%s\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "Content-Disposition: attachment; filename=\"%s\"\r\n"
        "\r\n",
        from, to, subject, boundary, boundary, body, boundary,
        attachment_filename, attachment_filename);

    if (smtp_write(io, command) < 0) return -1;

    /* Attachment contents are streamed from phone storage, not loaded all at once. */
    if (smtp_send_file_base64(io, attachment_path) < 0) return -1;

    /* Close the MIME message and end SMTP DATA. */
    snprintf(command, sizeof(command),
             "--%s--\r\n.\r\n", boundary);

    if (smtp_write(io, command) < 0 || smtp_expect(io, 250) < 0) return -1;

    /* QUIT is best-effort after the server confirms the email. */
    if (smtp_write(io, "QUIT\r\n") == 0) {
        (void)smtp_read_response(io);
    }

    return 0;
}