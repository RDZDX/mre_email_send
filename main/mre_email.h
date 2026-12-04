#include "vmio.h"
#include "vmgraph.h"
#include "vmstdlib.h"
#include "vmsys.h"
#include "vmtimer.h"
#include "vmsock.h"
#include "vmchset.h"
#include "bearssl.h"
#include "thread.h"

#ifdef __cplusplus
extern "C" {
#endif
void vm_main(void);
void handle_sysevt(VMINT message, VMINT param);
void handle_keyevt(VMINT event, VMINT keycode);
#ifdef __cplusplus
}
#endif
