#include "mre_email.h"
#include "config.h"
#include <stdio.h>
#include <string.h>
#include "vmsys.h"

struct InsecureX509 {
    const br_x509_class *vtable;
    int finished_cert;
    br_x509_decoder_context decoder;
};

struct TlsSession {
    VMINT socket;
    br_ssl_client_context client;
    br_x509_minimal_context default_x509;
    br_sslio_context io;
    unsigned char buffer[BR_SSL_BUFSIZE_BIDI];
};

static TlsSession tls;
static InsecureX509 insecure_x509;
static volatile VMBOOL socket_connected = VM_FALSE;
static volatile VMBOOL socket_error = VM_FALSE;
static VMBOOL send_requested = VM_FALSE;
static VMINT timer_id = -1;
static VMINT layer = -1;
static VMUINT8 *screen = NULL;
static char status_text[128] = "Left softkey: send test email";
static int active_apn = -1;

static void x509_start_chain(const br_x509_class **ctx, const char *name);
static void x509_start_cert(const br_x509_class **ctx, uint32_t length);
static void x509_append(const br_x509_class **ctx, const unsigned char *buf, size_t len);
static void x509_end_cert(const br_x509_class **ctx);
static unsigned x509_end_chain(const br_x509_class **ctx);
static const br_x509_pkey *x509_get_pkey(const br_x509_class *const *ctx, unsigned *usages);
static const br_x509_class insecure_vtable = {
    sizeof(InsecureX509), x509_start_chain, x509_start_cert, x509_append,
    x509_end_cert, x509_end_chain, x509_get_pkey
};
void vm_paint(VMINT width, VMINT height);
static int configure_default_apn(void);

static void set_status(const char *text) {
    strncpy(status_text, text, sizeof(status_text) - 1);
    status_text[sizeof(status_text) - 1] = '\0';
    if (layer >= 0) vm_paint(vm_graphic_get_screen_width(), vm_graphic_get_screen_height());
}

static int socket_read(void *ctx, unsigned char *buf, size_t len) {
    VMINT handle = *(VMINT *)ctx;
    for (;;) {
        VMINT n = vm_tcp_read(handle, buf, (VMUINT)len);
        if (n > 0) return n;
        if (socket_error) return -1;
        thread_next();
    }
}

static int socket_write(void *ctx, const unsigned char *buf, size_t len) {
    VMINT handle = *(VMINT *)ctx;
    size_t sent = 0;
    while (sent < len) {
        VMINT n = vm_tcp_write(handle, (void *)(buf + sent), (VMUINT)(len - sent));
        if (n > 0) sent += (size_t)n;
        else if (socket_error) return -1;
        else thread_next();
    }
    return (int)sent;
}

static void tcp_callback(VMINT handle, VMINT event) {
    (void)handle;
    if (event == VM_TCP_EVT_CONNECTED) socket_connected = VM_TRUE;
    else if (event == VM_TCP_EVT_HOST_NOT_FOUND ||
             event == VM_TCP_EVT_PIPE_BROKEN || event == VM_TCP_EVT_PIPE_CLOSED)
        socket_error = VM_TRUE;
}

static int write_all(const char *data) {
    if (br_sslio_write_all(&tls.io, data, strlen(data)) < 0) return -1;
    return br_sslio_flush(&tls.io) < 0 ? -1 : 0;
}

static int read_smtp_response(int expected_class) {
    char line[256];
    int code = -1;
    do {
        int pos = 0;
        char c;
        while (pos < (int)sizeof(line) - 1) {
            int n = br_sslio_read(&tls.io, &c, 1);
            if (n <= 0) return -1;
            if (c == '\n') break;
            if (c != '\r') line[pos++] = c;
        }
        line[pos] = '\0';
        if (pos >= 3 && line[0] >= '0' && line[0] <= '9' &&
            line[1] >= '0' && line[1] <= '9' && line[2] >= '0' && line[2] <= '9') {
            code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + line[2] - '0';
        } else {
            return -1;
        }
        if (code / 100 != expected_class) return -1;
    } while (line[3] == '-');
    return code;
}

//static void base64_encode(const char *input, char *output, size_t output_size) {
//    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
//    size_t i = 0, o = 0, n = strlen(input);
//    while (i < n && o + 4 < output_size) {
//        unsigned a = (unsigned char)input[i++];
//        unsigned b = i < n ? (unsigned char)input[i++] : 0;
//        unsigned c = i < n ? (unsigned char)input[i++] : 0;
//        output[o++] = alphabet[a >> 2];
//        output[o++] = alphabet[((a & 3) << 4) | (b >> 4)];
//        output[o++] = (i - 1 > n) ? '=' : alphabet[((b & 15) << 2) | (c >> 6)];
//        output[o++] = (i > n) ? '=' : alphabet[c & 63];
//    }
//    output[o] = '\0';
//}

static int base64_encode(const char *input, char *output, size_t output_size) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789+/";

    size_t n = strlen(input);
    size_t i = 0;
    size_t o = 0;

    while (i < n) {
        if (o + 4 >= output_size) {
            output[0] = '\0';
            return -1;
        }

        unsigned a = (unsigned char)input[i++];

        int have_b = (i < n);
        unsigned b = have_b ? (unsigned char)input[i++] : 0;

        int have_c = (i < n);
        unsigned c = have_c ? (unsigned char)input[i++] : 0;

        output[o++] = alphabet[a >> 2];
        output[o++] = alphabet[((a & 0x03) << 4) | (b >> 4)];
        output[o++] = have_b
            ? alphabet[((b & 0x0F) << 2) | (c >> 6)]
            : '=';

        output[o++] = have_c
            ? alphabet[c & 0x3F]
            : '=';
    }

    output[o] = '\0';
    return 0;
}

static int smtp_send_email(void) {
//    VMINT apn_handle;
    char command[512], encoded[256];
//    socket_connected = VM_FALSE;
//    socket_error = VM_FALSE;
    socket_connected = VM_FALSE;
    socket_error = VM_FALSE;

//    tls.socket = vm_tcp_connect((char *)SMTP_HOST, SMTP_PORT, 1, tcp_callback);


    if (active_apn < 0)
    {
        if (configure_default_apn() < 0)
        return -1;
    }

    tls.socket = vm_tcp_connect((char *)SMTP_HOST, SMTP_PORT, active_apn, tcp_callback);

    if (tls.socket < 0) { set_status("TCP connect failed"); return -1; }
    while (!socket_connected && !socket_error) thread_next();
    if (socket_error) { set_status("Network connection failed"); goto fail; }

    br_ssl_client_init_full(&tls.client, &tls.default_x509, NULL, 0);
    memset(&insecure_x509, 0, sizeof(insecure_x509));
    insecure_x509.vtable = &insecure_vtable;
    br_ssl_engine_set_x509(&tls.client.eng, &insecure_x509.vtable);
    br_ssl_engine_set_buffer(&tls.client.eng, tls.buffer, sizeof(tls.buffer), 1);
    br_ssl_client_reset(&tls.client, SMTP_HOST, 0);
    br_sslio_init(&tls.io, &tls.client.eng, socket_read, &tls.socket,
                  socket_write, &tls.socket);

    set_status("TLS connected; waiting for SMTP...");
    if (read_smtp_response(2) < 0) { set_status("SMTP greeting failed"); goto fail; }
    snprintf(command, sizeof(command), "EHLO nokia-mre\r\n");
    if (write_all(command) < 0 || read_smtp_response(2) < 0) { set_status("EHLO failed"); goto fail; }

    if (write_all("AUTH LOGIN\r\n") < 0 || read_smtp_response(3) < 0) { set_status("SMTP AUTH LOGIN unavailable"); goto fail; }
    base64_encode(SMTP_USERNAME, encoded, sizeof(encoded));
    snprintf(command, sizeof(command), "%s\r\n", encoded);
    if (write_all(command) < 0 || read_smtp_response(3) < 0) { set_status("SMTP username rejected"); goto fail; }
    base64_encode(SMTP_PASSWORD, encoded, sizeof(encoded));
    snprintf(command, sizeof(command), "%s\r\n", encoded);
    if (write_all(command) < 0 || read_smtp_response(2) < 0) { set_status("SMTP password rejected"); goto fail; }

    snprintf(command, sizeof(command), "MAIL FROM:<%s>\r\n", MAIL_FROM);
    if (write_all(command) < 0 || read_smtp_response(2) < 0) { set_status("MAIL FROM failed"); goto fail; }
    snprintf(command, sizeof(command), "RCPT TO:<%s>\r\n", MAIL_TO);
    if (write_all(command) < 0 || read_smtp_response(2) < 0) { set_status("Recipient rejected"); goto fail; }
    if (write_all("DATA\r\n") < 0 || read_smtp_response(3) < 0) { set_status("SMTP DATA rejected"); goto fail; }

    snprintf(command, sizeof(command),
             "From: <%s>\r\nTo: <%s>\r\nSubject: %s\r\n"
             "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n"
             "Content-Transfer-Encoding: 8bit\r\n\r\n%s\r\n.\r\n",
             MAIL_FROM, MAIL_TO, MAIL_SUBJECT, MAIL_BODY);
    if (write_all(command) < 0 || read_smtp_response(2) < 0) { set_status("SMTP message send failed"); goto fail; }
    write_all("QUIT\r\n");
    read_smtp_response(2);
    set_status("Email sent successfully");
    vm_tcp_close(tls.socket);
    tls.socket = -1;
    return 0;

fail:
    if (tls.socket >= 0) { vm_tcp_close(tls.socket); tls.socket = -1; }
//    (void)apn_handle;
    return -1;
}

static void worker(void) {
    for (;;) {
        thread_next();
        if (send_requested) {
            send_requested = VM_FALSE;
            smtp_send_email();
        }
    }
}

static void timer_callback(VMINT tid) { (void)tid; thread_next(); }

void vm_main(void) {
    vm_reg_sysevt_callback(handle_sysevt);
    vm_reg_keyboard_callback(handle_keyevt);
    vm_font_set_font_size(VM_SMALL_FONT);
    thread_init();
    thread_create(0xFFFF, worker);
    timer_id = vm_create_timer(100, timer_callback);
}

void handle_sysevt(VMINT message, VMINT param) {
    (void)param;
    if (message == VM_MSG_CREATE || message == VM_MSG_ACTIVE) {
        layer = vm_graphic_create_layer(0, 0, vm_graphic_get_screen_width(), vm_graphic_get_screen_height(), -1);
        screen = vm_graphic_get_layer_buffer(layer);
        vm_graphic_set_clip(0, 0, vm_graphic_get_screen_width(), vm_graphic_get_screen_height());
        vm_paint(vm_graphic_get_screen_width(), vm_graphic_get_screen_height());
    } else if (message == VM_MSG_PAINT) {
        if (layer >= 0) screen = vm_graphic_get_layer_buffer(layer);
        vm_paint(vm_graphic_get_screen_width(), vm_graphic_get_screen_height());
    } else if (message == VM_MSG_INACTIVE || message == VM_MSG_QUIT) {
        if (timer_id >= 0) { vm_delete_timer(timer_id); timer_id = -1; }
        if (layer >= 0) { vm_graphic_delete_layer(layer); layer = -1; }
    }
}

void handle_keyevt(VMINT event, VMINT keycode) {
    if (event != VM_KEY_EVENT_UP) return;
    if (keycode == VM_KEY_LEFT_SOFTKEY) {
        if (!send_requested) { set_status("Connecting to SMTP..."); send_requested = VM_TRUE; }
    } else if (keycode == VM_KEY_RIGHT_SOFTKEY) {
        vm_exit_app();
    }
}

/* Small MRE text renderer used for the status display. */
void vm_paint(VMINT width, VMINT height) {
    if (layer < 0 || screen == NULL) return;
    VMWCHAR text[256] = {0};
    vm_ascii_to_ucs2(text, sizeof(text), status_text);
    vm_graphic_fill_rect(screen, 0, 0, width, height, VM_COLOR_WHITE, VM_COLOR_WHITE);
    vm_graphic_textout(screen, 2, 2, text, vm_wstrlen(text), VM_COLOR_BLACK);
    vm_graphic_flush_layer(&layer, 1);
}

static void x509_start_chain(const br_x509_class **ctx, const char *server_name) {
    InsecureX509 *x = (InsecureX509 *)ctx;
    br_x509_decoder_init(&x->decoder, NULL, NULL);
    x->finished_cert = 0;
    (void)server_name;
}
static void x509_start_cert(const br_x509_class **ctx, uint32_t length) { (void)ctx; (void)length; }
static void x509_append(const br_x509_class **ctx, const unsigned char *buf, size_t len) {
    InsecureX509 *x = (InsecureX509 *)ctx;
    if (!x->finished_cert) br_x509_decoder_push(&x->decoder, buf, len);
}
static void x509_end_cert(const br_x509_class **ctx) { ((InsecureX509 *)ctx)->finished_cert = 1; }
static unsigned x509_end_chain(const br_x509_class **ctx) { (void)ctx; return 0; }
static const br_x509_pkey *x509_get_pkey(const br_x509_class *const *ctx, unsigned *usages) {
    const InsecureX509 *x = (const InsecureX509 *)ctx;
    if (usages) *usages = BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN;
    return br_x509_decoder_get_pkey((br_x509_decoder_context *)&x->decoder);
}

static int configure_default_apn(void)
{
    vm_apn_info_ext apn;

    memset(&apn, 0, sizeof(apn));

    if (vm_get_default_apn_info(&apn) == 0)
    {
        if (vm_dtacct_set(0, apn.apn_info_id) < 0)
        {
            set_status("Cannot select default APN");
            return -1;
        }

        active_apn = VM_APN_USER_DEFINE;
    }
    else
    {
        active_apn = VM_TCP_APN_CMNET;
    }

    return 0;
}


