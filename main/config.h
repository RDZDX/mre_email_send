#ifndef MRE_EMAIL_CONFIG_H
#define MRE_EMAIL_CONFIG_H

#ifdef __cplusplus
extern "C" {
#endif

extern char SMTP_HOST[128];
extern int SMTP_PORT;
extern char SMTP_USERNAME[128];
extern char SMTP_PASSWORD[128];
extern char MAIL_FROM[128];
extern char MAIL_FROM_NAME[128];
extern char MAIL_TO[128];
extern char MAIL_SUBJECT[128];

int config_load(void);
const char* config_get(const char* section, const char* name, const char* def);
void config_unload(void);
void config_create_default(void);
int config_load_or_create(void);

#ifdef __cplusplus
}
#endif

#endif

