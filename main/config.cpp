#include <stdio.h>
#include <string.h>

#include "config.h"
#include "vmchset.h"
#include "vmio.h"
#include "vmstdlib.h"
#include "vmsys.h"
#include <stdlib.h>

#define CFG_MAX_ENTRIES 32
#define CFG_SEC_LEN     32
#define CFG_NAME_LEN    32
#define CFG_VALUE_LEN   1024

char SMTP_HOST[128];
int SMTP_PORT;
char SMTP_USERNAME[128];
char SMTP_PASSWORD[128];
char MAIL_FROM[128];
char MAIL_FROM_NAME[128];
char MAIL_TO[128];
char MAIL_SUBJECT[128];

struct config_entry {
    char section[CFG_SEC_LEN];
    char name[CFG_NAME_LEN];
    char value[CFG_VALUE_LEN];
};

static config_entry entries[CFG_MAX_ENTRIES];
static int entry_count = 0;

static char* trim(char* s) {
    char* e;
    while (*s == ' ' || *s == '\t') ++s;
    e = s + strlen(s);
    while (e > s &&
           (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == ';'))
        *--e = 0;
    return s;
}

static char* unquote(char* s) {
    size_t n = strlen(s);
    if (n >= 2 && s[0] == '"' && s[n - 1] == '"') {
        s[n - 1] = 0;
        ++s;
    }
    return s;
}

static void copy_str(char* dst, size_t cap, const char* src) {
    strncpy(dst, src, cap - 1);
    dst[cap - 1] = 0;
}

static void parse_buffer(char* data) {
    char section[CFG_SEC_LEN] = {0};
    char* line = data;

    while (line && *line && entry_count < CFG_MAX_ENTRIES) {
        char* next = strchr(line, '\n');
        char* eq;
        char* s;

        if (next) *next++ = 0;

        s = trim(line);

        if (*s && *s != '#' && *s != ';') {
            if (*s == '[') {
                char* end = strchr(s, ']');
                if (end) {
                    *end = 0;
                    copy_str(section, sizeof(section), trim(s + 1));
                }
            } else if ((eq = strchr(s, '=')) != NULL) {
                char* name;
                char* value;
                *eq = 0;
                name = trim(s);
                value = unquote(trim(eq + 1));
                if (*name) {
                    copy_str(entries[entry_count].section, CFG_SEC_LEN,
                             section);
                    copy_str(entries[entry_count].name, CFG_NAME_LEN, name);
                    copy_str(entries[entry_count].value, CFG_VALUE_LEN, value);
                    ++entry_count;
                }
            }
        }
        line = next;
    }
}

void create_selfapp_txt_filename(VMWSTR text, const char* extt) {
    VMWCHAR fullPath[100] = {0};
    VMWCHAR wfile_extension[8] = {0};

    vm_get_exec_filename(fullPath);
    vm_ascii_to_ucs2(wfile_extension, 8, (VMSTR)extt);
    vm_wstrncpy(text, fullPath, vm_wstrlen(fullPath) - 3);
    vm_wstrcat(text, wfile_extension);
}

int config_load(void) {
    VMWCHAR path[100] = {0};
    VMFILE fp;
    VMUINT size = 0, nread = 0;
    char* data;

    config_unload();
    create_selfapp_txt_filename(path, "txt");

    fp = vm_file_open(path, MODE_READ, FALSE);

    if (fp < 0) {
        config_create_default();

        fp = vm_file_open(path, MODE_READ, FALSE);

        if (fp < 0) return 0;
    }

    vm_file_seek(fp, 0, BASE_END);
    size = vm_file_tell(fp);
    vm_file_seek(fp, 0, BASE_BEGIN);

    data = (char*)vm_malloc(size + 1);
    if (!data) {
        vm_file_close(fp);
        return 0;
    }

    vm_file_read(fp, data, size, &nread);
    data[nread] = 0;
    vm_file_close(fp);

    char* p = data;
    if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB &&
        (unsigned char)p[2] == 0xBF)
        p += 3;
    parse_buffer(p);

    copy_str(SMTP_HOST, sizeof(SMTP_HOST),
             config_get("smtp", "host", "smtp.example.com"));

    SMTP_PORT = atoi(config_get("smtp", "port", "465"));

    copy_str(SMTP_USERNAME, sizeof(SMTP_USERNAME),
             config_get("auth", "username", "your@example.com"));

    copy_str(SMTP_PASSWORD, sizeof(SMTP_PASSWORD),
             config_get("auth", "password", "YOUR_PASSWORD"));

    copy_str(MAIL_FROM, sizeof(MAIL_FROM),
             config_get("mail", "from", "your@example.com"));

    copy_str(MAIL_FROM_NAME, sizeof(MAIL_FROM_NAME),
             config_get("mail", "from_name", "Name Surname"));

    copy_str(MAIL_TO, sizeof(MAIL_TO),
             config_get("mail", "to", "recipient@example.com"));

    copy_str(MAIL_SUBJECT, sizeof(MAIL_SUBJECT),
             config_get("mail", "subject", "Test from Nokia MRE"));

    vm_free(data);
    return 1;
}

const char* config_get(const char* section, const char* name, const char* def) {
    int i;
    if (!section) section = "";
    for (i = 0; i < entry_count; ++i) {
        if (strcmp(entries[i].section, section) == 0 &&
            strcmp(entries[i].name, name) == 0)
            return entries[i].value;
    }
    return def;
}

void config_unload(void) {
    memset(entries, 0, sizeof(entries));
    entry_count = 0;
}

static int is_secret(const char* section, const char* name) {
    return strcmp(section, "key") == 0 || strcmp(name, "key") == 0;
}

void config_create_default(void)
{
    VMWCHAR path[100];
    VMFILE fh;
    VMUINT written;

    create_selfapp_txt_filename(path, "txt");

    fh = vm_file_open(path, MODE_CREATE_ALWAYS_WRITE, FALSE);

    if (fh < 0)
        return;

    const char* cfg =
        "[smtp]\r\n"
        "host=\"smtp.example.com\"\r\n"
        "port=\"465\"\r\n"
        "\r\n"
        "[auth]\r\n"
        "username=\"your@example.com\"\r\n"
        "password=\"YOUR_PASSWORD\"\r\n"
        "\r\n"
        "[mail]\r\n"
        "from_name=\"Name Surname\"\r\n"
        "from=\"your@example.com\"\r\n"
        "to=\"recipient@example.com\"\r\n"
        "subject=\"Test from Nokia MRE\"\r\n";

    vm_file_write(fh, (VMCHAR*)cfg, (VMUINT)strlen(cfg), &written);

    vm_file_close(fh);
}

int config_load_or_create(void)
{
    if (config_load())
        return 1;

    config_create_default();

    return config_load();
}
