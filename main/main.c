#include <stdio.h>
#include <string.h>
#include <time.h>

#include "bearssl.h"
#include "config.h"
#include "stdint.h"
#include "string.h"
#include "thread.h"
#include "vmchset.h"
#include "vmeditor.h"
#include "vmgraph.h"
#include "vmio.h"
#include "vmsock.h"
#include "vmstdlib.h"
#include "vmsys.h"
#include "vmtimer.h"
#include "config.h"

#define VM_CHSET_DEST_BYTES 4096
#define UCS2_CHUNK_WORDS (VM_CHSET_DEST_BYTES / sizeof(VMWCHAR)) /* 2048 */
#define INITIAL_UCS2_BYTES (4096)
#define READ_CHUNK_BYTES 1024
#define MAX_UCS2_BYTES (512 * 1024)  //(1500 * 1024)

typedef struct InsecureX509 {
    const br_x509_class* vtable;
    int finished_cert;
    br_x509_decoder_context decoder;
} InsecureX509;

typedef struct TlsSession {
    VMINT socket;
    br_ssl_client_context client;
    br_x509_minimal_context default_x509;
    br_sslio_context io;
    unsigned char buffer[BR_SSL_BUFSIZE_BIDI];
} TlsSession;

VMINT layer_hdl[1];
vm_editor_font_attribute my_font = {0, 0, 0, 20};  // 16 18 14
static vm_input_mode_enum my_input_modes_lower_first[] = {VM_INPUT_MODE_MULTITAP_FIRST_UPPERCASE_ABC, VM_INPUT_MODE_123,
    VM_INPUT_MODE_123_SYMBOLS, VM_INPUT_MODE_NONE};
VMUINT8* layer_buf0 = NULL;
int font_height = 20;
VMBOOL is_malloc = VM_FALSE;
VMINT sw;
VMINT sh;
VMBOOL scan_enabled = VM_FALSE;
VMBOOL rearm = VM_FALSE;

static VMINT32 input_editor = 0;
static VMINT input_h;
static VMWCHAR left_label[32];
static VMWCHAR right_label[32];
static VMWCHAR center_label[32];
static VMWCHAR center_label1[32];
static VMWCHAR center_label2[32];
static VMWCHAR center_label3[32];
static VMWCHAR center_label4[32];
static VMWCHAR center_label5[32];
VMWCHAR outfile[100] = {0};
VMBOOL stop_by_user = VM_FALSE;
VMBOOL scan_paused_by_user = VM_FALSE;
static VMWSTR sms_data = NULL;

VMINT response = -1;
VMWCHAR bakfile[100] = {0};
static VMUWSTR ucs2_buf = NULL;
static VMINT ucs2_buf_bytes = 0;
static VMINT ucs2_len_words = 0;

static TlsSession tls;
static InsecureX509 insecure_x509;
static volatile VMBOOL socket_connected = VM_FALSE;
static volatile VMBOOL socket_error = VM_FALSE;
static VMBOOL send_requested = VM_FALSE;
static VMINT timer_id = -1;
static VMINT layer = -1;
static VMUINT8* screen = NULL;

static VMBOOL sending = VM_FALSE;
static VMINT send_result = 0;
static VMBOOL can_exit = VM_FALSE;
static const char *last_send_status = "Draft";

void handle_sysevt(VMINT message, VMINT param);
void handle_keyevt(VMINT event, VMINT keycode);
void func_center_key(void);
void func_left_key(void);
VMUINT32 ime_cb(VMINT32 h, vm_editor_message_struct_p m);
void create_auto_filename(VMWSTR text);
static VMINT save_history_to_utf8_chunked(VMWSTR outfile_path, const char *status);
void save_history(void);
void append_input(VMSTR msg);
void change_label_name(void);
static VMINT job(VMWCHAR* filepath, VMINT wlen);
VMINT app_load_file_into_editor(VMWSTR inpath);
static void ucs2_buf_init_empty(void);
static int utf8_trailing_partial_bytes(const uint8_t* buf, size_t len);
static VMINT load_utf8_file_to_ucs2_chunked(VMWSTR file_path);
static VMINT append_ucs2_words(VMWSTR src, VMINT src_words);
static VMINT ensure_ucs2_capacity_bytes(VMINT needed_bytes);
static void ucs2_history_make_room(int need_words);

static void x509_start_chain(const br_x509_class** ctx, const char* name);
static void x509_start_cert(const br_x509_class** ctx, uint32_t length);
static void x509_append(const br_x509_class** ctx, const unsigned char* buf, size_t len);
static void x509_end_cert(const br_x509_class** ctx);
static unsigned x509_end_chain(const br_x509_class** ctx);
static const br_x509_pkey* x509_get_pkey(const br_x509_class* const* ctx, unsigned* usages);
static const br_x509_class insecure_vtable = {
    sizeof(InsecureX509), x509_start_chain, x509_start_cert, x509_append,
    x509_end_cert,        x509_end_chain,   x509_get_pkey};
static int write_all(const char* data);
static void worker(void);
static void timer_callback(VMINT tid);
static int smtp_send_email(void);
static int smtp_send_ucs2_body(void);

void func_center_key(void) {

    if (rearm)
    {
        if (can_exit)
        {
            vm_exit_app();
        }
        return;
    }

    if (sending) {
        stop_by_user = VM_TRUE;
        return;
    }

    sending = VM_TRUE;
    stop_by_user = VM_FALSE;

    vm_editor_set_softkey(input_editor, center_label1, VM_CENTER_SOFTKEY, func_center_key); // Stop
    vm_editor_get_text(input_editor, ucs2_buf, ucs2_buf_bytes);
    ucs2_len_words = vm_wstrlen(ucs2_buf);
    send_requested = VM_TRUE;
    vm_editor_redraw_ime_screen();
    vm_editor_show(input_editor);
    return;
}

void func_left_key(void) {

    if (rearm) {
        vm_editor_set_softkey(input_editor, center_label, VM_CENTER_SOFTKEY, func_center_key); // Send
        vm_editor_redraw_ime_screen();
        vm_editor_show(input_editor);
        rearm = VM_FALSE;
        can_exit = VM_FALSE;
        stop_by_user = VM_FALSE;
    }

    save_history();
}

void vm_main(void) {
    layer_hdl[0] = -1;
//    handle_ptr = -1;
    vm_reg_sysevt_callback(handle_sysevt);
    sw = vm_graphic_get_screen_width();
    sh = vm_graphic_get_screen_height();
    input_h = sh - vm_editor_get_softkey_height();

    ucs2_buf_init_empty();

    if (!ucs2_buf) {
        vm_exit_app();
    }

    if (!config_load())
    {
        vm_exit_app();
        return;
    }

    vm_ascii_to_ucs2(left_label, sizeof(left_label), (VMSTR) "Save");
    vm_ascii_to_ucs2(center_label, sizeof(center_label), (VMSTR) "Send");
    vm_ascii_to_ucs2(center_label1, sizeof(center_label1), (VMSTR) "Stop");
    vm_ascii_to_ucs2(center_label2, sizeof(center_label2), (VMSTR) "Done");
    vm_ascii_to_ucs2(center_label3, sizeof(center_label3), (VMSTR) "Fail");
    vm_ascii_to_ucs2(center_label4, sizeof(center_label4), (VMSTR) "Canceld");
    vm_ascii_to_ucs2(center_label5, sizeof(center_label5), (VMSTR) "Wait");
    vm_ascii_to_ucs2(right_label, sizeof(right_label), (VMSTR) "Open");
    thread_init();
    thread_create(0xFFFF, worker);
    timer_id = vm_create_timer(100, timer_callback);
}

void handle_sysevt(VMINT message, VMINT param) {
    switch (message) {
        case VM_MSG_CREATE:
        case VM_MSG_ACTIVE:

            if (layer_hdl[0] == -1) {
                layer_hdl[0] = vm_graphic_create_layer(0, 0, sw, sh, -1);
                vm_graphic_set_clip(0, 0, sw, sh);
            }

            layer_buf0 = vm_graphic_get_layer_buffer(layer_hdl[0]);

            if (input_editor == 0) {
                input_editor = vm_editor_create(VM_EDITOR_MULTILINE, 0, 0, sw, input_h, ucs2_buf, ucs2_buf_bytes, VM_FALSE, layer_hdl[0]);
                vm_editor_set_bg_border_style(input_editor, VM_EDITOR_NO_BORDER, 0xFFFF, 0xFFFF);
                vm_editor_set_multiline_text_font(input_editor, my_font);
                vm_editor_set_margin(input_editor, 0, 0, 0, 0);
                vm_editor_set_IME(input_editor, VM_INPUT_TYPE_SENTENCE, my_input_modes_lower_first,
                                  VM_INPUT_MODE_MULTITAP_FIRST_UPPERCASE_ABC, ime_cb);
                vm_editor_set_softkey(input_editor, (VMUWSTR)left_label, VM_LEFT_SOFTKEY, func_left_key);
                vm_editor_set_softkey(input_editor, (VMUWSTR)center_label, VM_CENTER_SOFTKEY, func_center_key);
                vm_editor_set_softkey(input_editor, (VMUWSTR)right_label, VM_RIGHT_SOFTKEY, change_label_name);
                vm_editor_activate(input_editor, VM_FALSE);
            }

            vm_switch_power_saving_mode(turn_off_mode);

            break;

        case VM_MSG_PAINT:
            vm_switch_power_saving_mode(turn_off_mode);

            if (input_editor) {
                vm_editor_redraw_ime_screen();
                vm_editor_show(input_editor);
            }

            break;

        case VM_MSG_INACTIVE:

            if (input_editor) {
                vm_editor_close(input_editor);
                input_editor = 0;
            }

            if (layer_hdl[0] != -1) {
                vm_graphic_delete_layer(layer_hdl[0]);
                layer_hdl[0] = -1;
                layer_buf0 = NULL;
            }
            vm_graphic_reset_clip();
            vm_switch_power_saving_mode(turn_on_mode);

            break;

        case VM_MSG_QUIT:

            if (input_editor) {
                vm_editor_close(input_editor);
                input_editor = 0;
            }

            if (ucs2_buf) {
                vm_free(ucs2_buf);
                ucs2_buf = NULL;
                ucs2_buf_bytes = 0;
                ucs2_len_words = 0;
            }

            if (layer_hdl[0] != -1) {
                vm_graphic_delete_layer(layer_hdl[0]);
                layer_hdl[0] = -1;
                layer_buf0 = NULL;
            }

            break;
    }
}

VMUINT32 ime_cb(VMINT32 h, vm_editor_message_struct_p m) {
    if (!m) return 0;
    switch (m->message_id) {
        case VM_EDITOR_MESSAGE_ACTIVATE:
        case VM_EDITOR_MESSAGE_REDRAW_FLOATING_UI:
        case VM_EDITOR_MESSAGE_REDRAW_IMUI_RECTANGLE:
            break;
        case VM_EDITOR_MESSAGE_DEACTIVATE:
            break;
        default:
            break;
    }
    return 0;
}

void create_auto_filename(VMWSTR text) {
    VMINT drv;
    VMCHAR fAutoFileName[100] = {0};
    VMCHAR fData_text[100] = {0};
    struct vm_time_t curr_time;

    vm_get_time(&curr_time);

    if ((drv = vm_get_removable_driver()) < 0) {
        drv = vm_get_system_driver();
    }

    sprintf(fAutoFileName, "%c:\\", drv);
    sprintf(fData_text, "%02d%02d%02d%02d%02d.txt", curr_time.mon,
            curr_time.day, curr_time.hour, curr_time.min, curr_time.sec);
    strcat(fAutoFileName, fData_text);
    vm_ascii_to_ucs2(text, (strlen(fAutoFileName) + 1) * 2, fAutoFileName);
}

//static VMINT save_history_to_utf8_chunked(VMWSTR outfile_path) {
static VMINT save_history_to_utf8_chunked(VMWSTR outfile_path, const char *status) {

    if (!outfile_path) return -1;

    VMFILE fh = vm_file_open(outfile_path, MODE_CREATE_ALWAYS_WRITE, FALSE);

    if (fh < 0) return -2;

    VMWCHAR* u_chunk = (VMWCHAR*)vm_calloc((UCS2_CHUNK_WORDS + 4) * sizeof(VMWCHAR));

    VMCHAR* out_utf8 = (VMCHAR*)vm_calloc(VM_CHSET_DEST_BYTES + 8);

    if (!u_chunk || !out_utf8) {
        if (u_chunk) vm_free(u_chunk);

        if (out_utf8) vm_free(out_utf8);

        vm_file_close(fh);

        return -3;
    }

    VMINT history_len = ucs2_len_words;

    VMINT remaining = history_len;
    VMINT pos = 0;

char header[1024];
VMUINT written;

struct vm_time_t curr_time;
vm_get_time(&curr_time);

snprintf(
    header,
    sizeof(header),
    "From: %s\r\n"
    "To: %s\r\n"
    "Subject: %s\r\n"
    "Time: %04d.%02d.%02d %02d:%02d:%02d\r\n"
    "Status: %s\r\n"
    "\r\n",
    MAIL_FROM,
    MAIL_TO,
    MAIL_SUBJECT,
    curr_time.year,
    curr_time.mon,
    curr_time.day,
    curr_time.hour,
    curr_time.min,
    curr_time.sec,
    status
);

vm_file_write(fh, (void*)header, strlen(header), &written);

    while (remaining > 0) {
        VMINT take = (remaining > UCS2_CHUNK_WORDS) ? UCS2_CHUNK_WORDS : remaining;

        vm_wstrncpy(u_chunk, ucs2_buf + pos, take);

        u_chunk[take] = 0;

        VMINT conv = vm_chset_convert(VM_CHSET_UCS2, VM_CHSET_UTF8, (VMCHAR*)u_chunk,
                             (VMCHAR*)out_utf8, VM_CHSET_DEST_BYTES);

        if (conv != VM_CHSET_CONVERT_SUCCESS && conv != 0) {
            vm_free(u_chunk);
            vm_free(out_utf8);
            vm_file_close(fh);

            return -4;
        }

        written = 0;

        vm_file_write(fh, out_utf8, (VMUINT)strlen((VMSTR)out_utf8), &written);

        pos += take;
        remaining -= take;
    }

    vm_free(u_chunk);
    vm_free(out_utf8);

    vm_file_close(fh);

    return 0;
}

void save_history(void)
{
    vm_editor_get_text(input_editor, ucs2_buf, ucs2_buf_bytes);
    ucs2_len_words = vm_wstrlen(ucs2_buf);
    create_auto_filename(outfile);
    save_history_to_utf8_chunked(outfile, last_send_status);
    last_send_status = "Draft";
}

void change_label_name(void) { response = vm_selector_run(0, 0, job); }

static VMINT job(VMWCHAR* filepath, VMINT wlen) {
    vm_wstrcpy(outfile, filepath);
    app_load_file_into_editor(filepath);

    return 0;
}

VMINT app_load_file_into_editor(VMWSTR inpath) {
    if (!inpath) return -1;

    ucs2_buf_init_empty();

    VMINT res = load_utf8_file_to_ucs2_chunked(inpath);

    if (res < 0) return res;

    vm_editor_set_default_text(input_editor, ucs2_buf);

    return res;
}

static void ucs2_buf_init_empty(void) {
    if (ucs2_buf) {
        vm_free(ucs2_buf);
        ucs2_buf = NULL;
    }

    ucs2_buf_bytes = 0;
    ucs2_len_words = 0;
    ensure_ucs2_capacity_bytes(INITIAL_UCS2_BYTES);
    if (ucs2_buf) ucs2_buf[0] = 0;
}

static int utf8_trailing_partial_bytes(const uint8_t* buf, size_t len) {
    if (!buf || len == 0) return 0;

    unsigned char last = buf[len - 1];
    if ((last & 0x80) == 0) return 0; /* ASCII */

    if ((last & 0xC0) != 0x80) {
        if ((last & 0xE0) == 0xC0) return 1;
        if ((last & 0xF0) == 0xE0) return 1;
        if ((last & 0xF8) == 0xF0) return 1;
        return 0;
    }

    size_t i = len;
    while (i > 0 && (buf[i - 1] & 0xC0) == 0x80) {
        --i;
    }

    if (i == 0) return (int)len;

    unsigned char lead = buf[i - 1];
    int needed = 0;

    if ((lead & 0xE0) == 0xC0)
        needed = 1;
    else if ((lead & 0xF0) == 0xE0)
        needed = 2;
    else if ((lead & 0xF8) == 0xF0)
        needed = 3;
    else
        return 0;

    int cont = (int)(len - i);

    if (cont < needed) return (int)(len - i + 1);

    return 0;
}

static VMINT load_utf8_file_to_ucs2_chunked(VMWSTR file_path) {
    if (!file_path) return -1;

    VMFILE fh = vm_file_open(file_path, MODE_READ, TRUE);
    if (fh < 0) return -1;

    uint8_t* read_buf = (uint8_t*)vm_calloc(READ_CHUNK_BYTES + 8);
    uint8_t* pending =  (uint8_t*)vm_calloc(8); /* max trailing UTF-8 bytes at chunk boundary */
    VMWCHAR* temp_ucs2 = (VMWCHAR*)vm_calloc((UCS2_CHUNK_WORDS + 4) * sizeof(VMWCHAR));

    if (!read_buf || !pending || !temp_ucs2) {
        if (read_buf) vm_free(read_buf);
        if (pending) vm_free(pending);
        if (temp_ucs2) vm_free(temp_ucs2);
        vm_file_close(fh);
        return -1;
    }

    size_t pending_len = 0;

    while (!vm_file_is_eof(fh)) {
        VMUINT nread = 0;
        VMINT rc = vm_file_read(fh, read_buf, READ_CHUNK_BYTES, &nread);

        if (rc <= 0 && !vm_file_is_eof(fh)) {
            vm_free(read_buf);
            vm_free(pending);
            vm_free(temp_ucs2);
            vm_file_close(fh);
            return -2;
        }

        if (nread == 0) break;

        size_t total_len = pending_len + nread;
        uint8_t* work = (uint8_t*)vm_calloc(total_len + 1);
        if (!work) {
            vm_free(read_buf);
            vm_free(pending);
            vm_free(temp_ucs2);
            vm_file_close(fh);
            return -1;
        }

        memcpy(work, pending, pending_len);
        memcpy(work + pending_len, read_buf, nread);

        size_t keep = (size_t)utf8_trailing_partial_bytes(work, total_len);
        size_t process_len = total_len - keep;

        if (process_len > 0) {
            work[process_len] = 0;

            VMINT conv = vm_chset_convert(VM_CHSET_UTF8, VM_CHSET_UCS2, (VMCHAR*)work,
                                 (VMCHAR*)temp_ucs2, VM_CHSET_DEST_BYTES);

            if (conv != VM_CHSET_CONVERT_SUCCESS && conv != 0) {
                vm_free(work);
                vm_free(read_buf);
                vm_free(pending);
                vm_free(temp_ucs2);
                vm_file_close(fh);
                return -3;
            }

            VMINT words = vm_wstrlen(temp_ucs2);
            if (words > 0) {
                if (append_ucs2_words(temp_ucs2, words) < 0) {
                    vm_free(work);
                    vm_free(read_buf);
                    vm_free(pending);
                    vm_free(temp_ucs2);
                    vm_file_close(fh);
                    return -4;
                }
            }
        }

        if (keep > 0) {
            memcpy(pending, work + process_len, keep);
        }
        pending_len = keep;

        vm_free(work);
    }

    if (pending_len > 0) {
        vm_free(read_buf);
        vm_free(pending);
        vm_free(temp_ucs2);
        vm_file_close(fh);
        return -5;
    }

    vm_free(read_buf);
    vm_free(pending);
    vm_free(temp_ucs2);
    vm_file_close(fh);

    return ucs2_len_words;
}

static VMINT append_ucs2_words(VMWSTR src, VMINT src_words) {
    if (!src || src_words <= 0) return 0;

    VMINT needed_bytes = (ucs2_len_words + src_words + 1) * sizeof(VMWCHAR);
    if (needed_bytes > MAX_UCS2_BYTES) return -1;

    if (ensure_ucs2_capacity_bytes(needed_bytes) < 0) return -1;

    VMINT free_words = (ucs2_buf_bytes / sizeof(VMWCHAR)) - ucs2_len_words;
    if (free_words <= 0) return -1;

    VMINT copied = vm_safe_wstrcpy(ucs2_buf + ucs2_len_words, free_words, src);

    ucs2_len_words += copied;
    ucs2_buf[ucs2_len_words] = 0;

    return copied;
}

static VMINT ensure_ucs2_capacity_bytes(VMINT needed_bytes) {
    if (needed_bytes <= ucs2_buf_bytes) return 0;
    if (needed_bytes > MAX_UCS2_BYTES) return -1;
    VMINT new_bytes = ucs2_buf_bytes ? ucs2_buf_bytes * 2 : INITIAL_UCS2_BYTES;
    while (new_bytes < needed_bytes) {
        new_bytes *= 2;
        if (new_bytes > MAX_UCS2_BYTES) {
            new_bytes = MAX_UCS2_BYTES;
            break;
        }
    }
    if (new_bytes > MAX_UCS2_BYTES) new_bytes = MAX_UCS2_BYTES;
    if (new_bytes < needed_bytes) return -1;

    if (ucs2_buf == NULL) {
        ucs2_buf = (VMUWSTR)vm_malloc(new_bytes);
        if (!ucs2_buf) {
            ucs2_buf_bytes = 0;
            return -1;
        }
    } else {
        void* p = NULL;
        p = vm_realloc(ucs2_buf, new_bytes);
        if (!p) return -1;
        ucs2_buf = (VMUWSTR)p;
    }
    ucs2_buf_bytes = new_bytes;
    return 0;
}

static void ucs2_history_make_room(int need_words) {
    if (!ucs2_buf || ucs2_len_words <= 0) return;

    while ((ucs2_len_words + need_words + 1) * sizeof(VMWCHAR) >
           MAX_UCS2_BYTES) {
        int drop = ucs2_len_words / 4;

        if (drop <= 0) drop = 1;

        if (drop > ucs2_len_words) drop = ucs2_len_words;

        while (drop < ucs2_len_words && ucs2_buf[drop] != '\n') {
            ++drop;
        }

        if (drop < ucs2_len_words) ++drop;

        memmove(ucs2_buf, ucs2_buf + drop,
                (ucs2_len_words - drop + 1) * sizeof(VMWCHAR));

        ucs2_len_words -= drop;
    }
}

static int socket_read(void* ctx, unsigned char* buf, size_t len) {
    VMINT handle = *(VMINT*)ctx;
    for (;;) {
        VMINT n = vm_tcp_read(handle, buf, (VMUINT)len);
        if (n > 0) return n;
        if (socket_error) return -1;
        thread_next();
    }
}

static int socket_write(void* ctx, const unsigned char* buf, size_t len) {
    VMINT handle = *(VMINT*)ctx;
    size_t sent = 0;
    while (sent < len) {
        VMINT n =
            vm_tcp_write(handle, (void*)(buf + sent), (VMUINT)(len - sent));
        if (n > 0)
            sent += (size_t)n;
        else if (socket_error)
            return -1;
        else
            thread_next();
    }
    return (int)sent;
}

static void tcp_callback(VMINT handle, VMINT event) {
    (void)handle;
    if (event == VM_TCP_EVT_CONNECTED)
        socket_connected = VM_TRUE;
    else if (event == VM_TCP_EVT_HOST_NOT_FOUND ||
             event == VM_TCP_EVT_PIPE_BROKEN || event == VM_TCP_EVT_PIPE_CLOSED)
        socket_error = VM_TRUE;
}

static int write_all(const char* data) {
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
        if (pos >= 3 && line[0] >= '0' && line[0] <= '9' && line[1] >= '0' &&
            line[1] <= '9' && line[2] >= '0' && line[2] <= '9') {
            code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + line[2] - '0';
        } else {
            return -1;
        }
        if (code / 100 != expected_class) return -1;
    } while (line[3] == '-');
    return code;
}

static int base64_encode(const char* input, char* output, size_t output_size) {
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
        output[o++] = have_b ? alphabet[((b & 0x0F) << 2) | (c >> 6)] : '=';

        output[o++] = have_c ? alphabet[c & 0x3F] : '=';
    }

    output[o] = '\0';
    return 0;
}

static int smtp_send_email(void) {
    char command[512], encoded[256];
    socket_connected = VM_FALSE;
    socket_error = VM_FALSE;

    if (stop_by_user) return -1;

    tls.socket = vm_tcp_connect((char*)SMTP_HOST, SMTP_PORT, 1, tcp_callback);
    if (tls.socket < 0) {
//        set_status("TCP connect failed");
        return -1;
    }
    while (!socket_connected && !socket_error) thread_next();
    if (socket_error) {
//        set_status("Network connection failed");
        goto fail;
    }

    br_ssl_client_init_full(&tls.client, &tls.default_x509, NULL, 0);
    memset(&insecure_x509, 0, sizeof(insecure_x509));
    insecure_x509.vtable = &insecure_vtable;
    br_ssl_engine_set_x509(&tls.client.eng, &insecure_x509.vtable);
    br_ssl_engine_set_buffer(&tls.client.eng, tls.buffer, sizeof(tls.buffer),
                             1);
    br_ssl_client_reset(&tls.client, SMTP_HOST, 0);
    br_sslio_init(&tls.io, &tls.client.eng, socket_read, &tls.socket,
                  socket_write, &tls.socket);

//    set_status("TLS connected; waiting for SMTP...");
    if (read_smtp_response(2) < 0) {
//        set_status("SMTP greeting failed");
        goto fail;
    }
    snprintf(command, sizeof(command), "EHLO nokia-mre\r\n");
    if (write_all(command) < 0 || read_smtp_response(2) < 0) {
//        set_status("EHLO failed");
        goto fail;
    }

    if (write_all("AUTH LOGIN\r\n") < 0 || read_smtp_response(3) < 0) {
//        set_status("SMTP AUTH LOGIN unavailable");
        goto fail;
    }
    base64_encode(SMTP_USERNAME, encoded, sizeof(encoded));
    snprintf(command, sizeof(command), "%s\r\n", encoded);
    if (write_all(command) < 0 || read_smtp_response(3) < 0) {
//        set_status("SMTP username rejected");
        goto fail;
    }
    base64_encode(SMTP_PASSWORD, encoded, sizeof(encoded));
    snprintf(command, sizeof(command), "%s\r\n", encoded);
    if (write_all(command) < 0 || read_smtp_response(2) < 0) {
//        set_status("SMTP password rejected");
        goto fail;
    }

    if (stop_by_user) {
//        set_status("Cancelled");
        goto fail;
    }

    snprintf(command, sizeof(command), "MAIL FROM:<%s>\r\n", MAIL_FROM);
    if (write_all(command) < 0 || read_smtp_response(2) < 0) {
//        set_status("MAIL FROM failed");
        goto fail;
    }

    if (stop_by_user) {
//        set_status("Cancelled");
        goto fail;
    }

    snprintf(command, sizeof(command), "RCPT TO:<%s>\r\n", MAIL_TO);
    if (write_all(command) < 0 || read_smtp_response(2) < 0) {
//        set_status("Recipient rejected");
        goto fail;
    }

    if (stop_by_user) {
//        set_status("Cancelled");
        goto fail;
    }

    if (write_all("DATA\r\n") < 0 || read_smtp_response(3) < 0) {
//        set_status("SMTP DATA rejected");
        goto fail;
    }

    if (stop_by_user) {
//        set_status("Cancelled");
        goto fail;
    }

//    snprintf(command, sizeof(command),

//             "From: <%s>\r\n"
//             "To: <%s>\r\n"
//             "Subject: %s\r\n"
//             "MIME-Version: 1.0\r\n"
//             "Content-Type: text/plain; charset=UTF-8\r\n"
//             "Content-Transfer-Encoding: 8bit\r\n"
//             "\r\n",

//             MAIL_FROM, MAIL_TO, MAIL_SUBJECT);

    snprintf(command, sizeof(command),
             "From: \"%s\" <%s>\r\n"
             "To: <%s>\r\n"
             "Subject: %s\r\n"
             "MIME-Version: 1.0\r\n"
             "Content-Type: text/plain; charset=UTF-8\r\n"
             "Content-Transfer-Encoding: 8bit\r\n"
             "\r\n",
             MAIL_FROM_NAME,
             MAIL_FROM,
             MAIL_TO,
             MAIL_SUBJECT);

    if (write_all(command) < 0) {
//        set_status("Header send failed");
        goto fail;
    }

    if (smtp_send_ucs2_body() < 0) {
//        set_status("Body send failed");
        goto fail;
    }

    if (write_all("\r\n.\r\n") < 0) {
//        set_status("End DATA failed");
        goto fail;
    }

    if (read_smtp_response(2) < 0) {
//        set_status("SMTP message send failed");
        goto fail;
    }

    write_all("QUIT\r\n");
    read_smtp_response(2);
//    set_status("Email sent successfully");
    vm_tcp_close(tls.socket);
    tls.socket = -1;
    return 0;

fail:
    if (tls.socket >= 0) {
        vm_tcp_close(tls.socket);
        tls.socket = -1;
    }
    return -1;
}

static void worker(void) {
    for (;;) {
        thread_next();
        if (send_requested) {
            send_requested = VM_FALSE;

            if (smtp_send_email() == 0) {
                sending = VM_FALSE;

                send_result = 1;  // success

            } else {
                sending = VM_FALSE;

                send_result = -1;  // fail
            }
        }
    }
}

static void timer_callback(VMINT tid) {
    (void)tid;

    thread_next();

    if (send_result == 0 && stop_by_user && !rearm) {
        vm_editor_set_softkey(input_editor, center_label5, VM_CENTER_SOFTKEY, func_center_key);  /* Wait */

        vm_editor_redraw_ime_screen();
        vm_editor_show(input_editor);
//        rearm = VM_TRUE;
    }

    if (send_result == 1) {
        vm_editor_set_softkey(input_editor, center_label2, VM_CENTER_SOFTKEY, func_center_key); /* Done */

        vm_editor_redraw_ime_screen();
        vm_editor_show(input_editor);

        send_result = 0;
        rearm = VM_TRUE;
        can_exit = VM_TRUE;
        last_send_status = "Done";
    }

    if (send_result == -1 && stop_by_user) {
        vm_editor_set_softkey(input_editor, center_label4, VM_CENTER_SOFTKEY, func_center_key); /* Canceled */

        vm_editor_redraw_ime_screen();
        vm_editor_show(input_editor);

        send_result = 0;
        rearm = VM_TRUE;
        can_exit = VM_TRUE;
        last_send_status = "Canceld";

    } else if (send_result == -1){
        vm_editor_set_softkey(input_editor, center_label3, VM_CENTER_SOFTKEY, func_center_key); /* Fail */

        vm_editor_redraw_ime_screen();
        vm_editor_show(input_editor);

        send_result = 0;
        rearm = VM_TRUE;
        can_exit = VM_TRUE;
        last_send_status = "Fail";
   }

}

static void x509_start_chain(const br_x509_class** ctx, const char* server_name) {
    InsecureX509* x = (InsecureX509*)ctx;
    br_x509_decoder_init(&x->decoder, NULL, NULL);
    x->finished_cert = 0;
    (void)server_name;
}

static void x509_start_cert(const br_x509_class** ctx, uint32_t length) {
    (void)ctx;
    (void)length;
}

static void x509_append(const br_x509_class** ctx, const unsigned char* buf, size_t len) {
    InsecureX509* x = (InsecureX509*)ctx;
    if (!x->finished_cert) br_x509_decoder_push(&x->decoder, buf, len);
}

static void x509_end_cert(const br_x509_class** ctx) {
    ((InsecureX509*)ctx)->finished_cert = 1;
}

static unsigned x509_end_chain(const br_x509_class** ctx) {
    (void)ctx;
    return 0;
}

static const br_x509_pkey* x509_get_pkey(const br_x509_class* const* ctx,
                                         unsigned* usages) {
    const InsecureX509* x = (const InsecureX509*)ctx;
    if (usages) *usages = BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN;
    return br_x509_decoder_get_pkey((br_x509_decoder_context*)&x->decoder);
}

//static void set_status(const char* text) {
//    strncpy(status_text, text, sizeof(status_text) - 1);

//    status_text[sizeof(status_text) - 1] = '\0';
//}

static int smtp_send_ucs2_body(void) {
    VMWCHAR u_chunk[1025];
    char utf8_chunk[4096];

    VMINT remaining = ucs2_len_words;
    VMINT pos = 0;

    while (remaining > 0) {
        VMINT take = remaining > 1024 ? 1024 : remaining;

        vm_wstrncpy(u_chunk, ucs2_buf + pos, take);

        u_chunk[take] = 0;

        memset(utf8_chunk, 0, sizeof(utf8_chunk));

        if (vm_chset_convert(VM_CHSET_UCS2, VM_CHSET_UTF8, (VMCHAR*)u_chunk,
                             utf8_chunk, sizeof(utf8_chunk)) < 0) {
            return -1;
        }

        if (write_all(utf8_chunk) < 0) return -1;

        pos += take;
        remaining -= take;

        if (stop_by_user) return -1;
    }

    return 0;
}
