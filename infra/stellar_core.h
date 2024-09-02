#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include "stellar/stellar.h"

// TODO fix plugin manager, delete this function
struct plugin_manager_schema *stellar_get_plugin_manager(const struct stellar *st);
void stellar_set_plugin_manger(struct stellar *st, struct plugin_manager_schema *plug_mgr);

#ifdef __cplusplus
}
#endif
