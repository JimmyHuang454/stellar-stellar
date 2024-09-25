#include "module_manager_interna.h"

#include "stellar/module_manager.h"
#include "stellar/utils.h"
#include <dlfcn.h>
#include <stdbool.h>
#include <assert.h>
#include <string.h>


/*******************************************
 * module manager internal API *
 *******************************************/

toml_table_t *toml_parse_file_path(const char *toml_conf_path)
{
	if(toml_conf_path==NULL)return NULL;
    FILE* fp = fopen(toml_conf_path, "r");
	if(fp==NULL)return NULL;
    char errbuf[256];
    toml_table_t* conf = toml_parse_file(fp, errbuf, sizeof(errbuf));
    fclose(fp);	
	if(conf==NULL) fprintf(stderr, "Error parsing toml: %s\n", errbuf);
	return conf;
}	

int module_specs_load(toml_table_t* conf, struct module_spec_load **mod_spec)
{
	if(conf==NULL|| mod_spec==NULL) return 0;
	int mod_num = 0;
    toml_array_t* mod_array = toml_array_in(conf, "module");
	if(mod_array==NULL)goto MODULE_SPEC_LOAD_ERROR;
    mod_num = toml_array_nelem(mod_array);
    *mod_spec = CALLOC(struct module_spec_load, mod_num);

    for (int i = 0; i < mod_num; i++) {
        toml_table_t* toml_mod = toml_table_at(mod_array, i);

        const char *path_raw = toml_raw_in(toml_mod, "path");
        const char *init_func_name_raw = toml_raw_in(toml_mod, "init");
        const char *exit_func_name_raw = toml_raw_in(toml_mod, "exit");
        char *path = NULL;
        char *init_func_name = NULL;
        char *exit_func_name = NULL;
        if (toml_rtos(path_raw, &path) || toml_rtos(init_func_name_raw, &init_func_name) ||
            toml_rtos(exit_func_name_raw, &exit_func_name))
        {
            goto MODULE_SPEC_LOAD_ERROR;
        }
        void* handle = dlopen(path, RTLD_NOW|RTLD_LAZY|RTLD_GLOBAL);
        if (!handle) {
            fprintf(stderr, "Error loading module %s: %s\n", path, dlerror());
            goto MODULE_SPEC_LOAD_ERROR;
        }

        mod_spec[i]->on_init_cb = (module_on_init_func *) dlsym(handle, init_func_name);
        if (!mod_spec[i]->on_init_cb) {
            fprintf(stderr, "Could not load init function %s: %s\n", init_func_name, dlerror());
        }

        mod_spec[i]->on_exit_cb = (module_on_exit_func *) dlsym(handle, exit_func_name);
        if (!mod_spec[i]->on_exit_cb) {
            fprintf(stderr, "Could not load exit function %s: %s\n", exit_func_name, dlerror());
        }
		mod_spec[i]->path=path;
		mod_spec[i]->init_cb_name=init_func_name;
		mod_spec[i]->exit_cb_name=exit_func_name;
    }
    return mod_num;	
MODULE_SPEC_LOAD_ERROR:
	if(*mod_spec)FREE(*mod_spec);
	return 0;	
}

struct stellar_module_manager *stellar_module_manager_new_with_toml(toml_table_t *conf, int max_thread_num, struct mq_schema *mq_schema)
{
	
	struct stellar_module_manager *mod_mgr = CALLOC(struct stellar_module_manager, 1);
	mod_mgr->schema.max_thread_num=max_thread_num;
	mod_mgr->schema.mq_schema=mq_schema;
	mod_mgr->schema.load_module_num = module_specs_load(conf, &mod_mgr->schema.module_specs);

	// TODO: store module specific in hash
	for(int i = 0; i < mod_mgr->schema.load_module_num; i++)
	{
		if (mod_mgr->schema.module_specs[i].on_init_cb != NULL)
		{
			mod_mgr->schema.module_specs[i].mod=mod_mgr->schema.module_specs[i].on_init_cb(mod_mgr);
			if(stellar_module_manager_get_module(mod_mgr, mod_mgr->schema.module_specs[i].mod->name)==NULL)
			{
				mod_mgr->schema.module_specs[i].is_init_succ=true;
			}
			else 
			{
				fprintf(stderr, "Module %s already exists\n", mod_mgr->schema.module_specs[i].mod->name);
				if(mod_mgr->schema.module_specs[i].on_exit_cb)mod_mgr->schema.module_specs[i].on_exit_cb(mod_mgr, mod_mgr->schema.module_specs[i].mod);
				assert(0);
			}
		}
	}
	return mod_mgr;
}

/*******************************************
 * stellar module manager API *
 *******************************************/

struct stellar_module_manager *stellar_module_manager_new(const char *module_spec_toml_path, int max_thread_num, struct mq_schema *mq_schema)
{
	toml_table_t *conf = toml_parse_file_path(module_spec_toml_path);
	struct stellar_module_manager *mod_mgr=stellar_module_manager_new_with_toml(conf, max_thread_num, mq_schema);
	if(conf)toml_free(conf);
	if(module_spec_toml_path)mod_mgr->module_spec_toml_path=strdup(module_spec_toml_path);
	return mod_mgr;
}

void stellar_module_manager_free(struct stellar_module_manager *mod_mgr)
{
	if(mod_mgr==NULL)return;
	if(mod_mgr->module_spec_toml_path)FREE(mod_mgr->module_spec_toml_path);
    if (mod_mgr->schema.module_specs)
    {
        for (int i = 0; i < mod_mgr->schema.load_module_num; i++)
        {
            if (mod_mgr->schema.module_specs[i].on_exit_cb != NULL &&
                mod_mgr->schema.module_specs[i].is_init_succ)
            {
                mod_mgr->schema.module_specs[i].on_exit_cb(mod_mgr, mod_mgr->schema.module_specs[i].mod);
            }
			if(mod_mgr->schema.module_specs[i].path)FREE(mod_mgr->schema.module_specs[i].path);
			if(mod_mgr->schema.module_specs[i].init_cb_name)FREE(mod_mgr->schema.module_specs[i].init_cb_name);
			if(mod_mgr->schema.module_specs[i].exit_cb_name)FREE(mod_mgr->schema.module_specs[i].exit_cb_name);
        }
		FREE(mod_mgr->schema.module_specs);
    }
    FREE(mod_mgr);
	return;
}

int stellar_module_manager_get_max_thread_num(struct stellar_module_manager*mod_mgr)
{
	if(mod_mgr==NULL)return -1;
	return mod_mgr->schema.max_thread_num;
}

struct mq_schema *stellar_module_manager_get_mq_schema(struct stellar_module_manager *mod_mgr)
{
	if(mod_mgr==NULL)return NULL;
	return mod_mgr->schema.mq_schema;
}

const char *stellar_module_manager_get_toml_path(struct stellar_module_manager *mod_mgr)
{
	if(mod_mgr==NULL)return NULL;
	return mod_mgr->module_spec_toml_path;
}

__thread int local_thread_id=-1;
__thread struct mq_runtime *local_mq_rt=NULL;

int stellar_module_manager_get_thread_id(struct stellar_module_manager* mod_mgr __unused)
{
	return local_thread_id;
}

struct mq_runtime *stellar_module_manager_get_mq_runtime(struct stellar_module_manager *mod_mgr __unused)
{
	return local_mq_rt;
}

void stellar_module_manager_register_thread(struct stellar_module_manager* mod_mgr __unused, int thread_id, struct mq_runtime *mq_rt)
{
	local_thread_id=thread_id;
	local_mq_rt=mq_rt;
	return;
}

struct stellar_module *stellar_module_manager_get_module(struct stellar_module_manager *mod_mgr, const char *module_name)
{
	if(mod_mgr==NULL || module_name == NULL)return NULL;
	if (mod_mgr->schema.module_specs)
	{
		for(int i=0; i<mod_mgr->schema.load_module_num; i++)
		{
			if(mod_mgr->schema.module_specs[i].mod == NULL)break;
			if(strcmp(mod_mgr->schema.module_specs[i].mod->name, module_name)==0 && mod_mgr->schema.module_specs[i].is_init_succ)
			{
				return mod_mgr->schema.module_specs[i].mod;
			}
		}
	}
	return NULL;
} 

/*******************************************
 * stellar module API *
 *******************************************/


struct stellar_module *stellar_module_new(const char *name, void *ctx)
{
	struct stellar_module *mod = CALLOC(struct stellar_module, 1);
	memcpy(mod->name, name, MIN(NAME_MAX, strlen(name)));
	mod->module_ctx=ctx;
	return mod;
}

void stellar_module_free(struct stellar_module *mod)
{
	if(mod==NULL)return;
	FREE(mod);
	return;
}

void * stellar_module_get_ctx(struct stellar_module *mod)
{
	if(mod==NULL)return NULL;
	return mod->module_ctx;
}

void stellar_module_set_ctx(struct stellar_module *mod, void *ctx)
{
	if(mod==NULL)return;
	mod->module_ctx=ctx;
	return;
}

const char *stellar_module_get_name(struct stellar_module* mod)
{
	if(mod==NULL)return NULL;
	return mod->name;
}

void stellar_module_set_name(struct stellar_module* mod, const char *name)
{
	if(mod==NULL)return;
	memcpy(mod->name, name, MIN(NAME_MAX, strlen(name)));
	return;
}
#define TOPIC_POLLING "POLLING"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
static void stellar_module_manager_on_polling_dispatch(int topic_id __unused, 
									 void *msg __unused, 
									on_msg_cb_func* on_msg_cb, 
									 void *on_msg_cb_arg, 
									 void *dispatch_arg)
{
	struct stellar_module_manager *mod_mgr=(struct stellar_module_manager *)dispatch_arg;
	module_on_polling_func *polling = (module_on_polling_func *)on_msg_cb;
	polling(mod_mgr, on_msg_cb_arg);
}

int stellar_module_manager_polling_subscribe(struct stellar_module_manager* mod_mgr,  module_on_polling_func on_polling, void *polling_arg)
{
	mod_mgr->schema.polling_topic_id=mq_schema_get_topic_id(mod_mgr->schema.mq_schema, TOPIC_POLLING);
	if(mod_mgr->schema.polling_topic_id<0)
	{
		mod_mgr->schema.polling_topic_id=mq_schema_create_topic(mod_mgr->schema.mq_schema, TOPIC_POLLING, stellar_module_manager_on_polling_dispatch, mod_mgr, NULL, NULL);
	}
	return mq_schema_subscribe(mod_mgr->schema.mq_schema, mod_mgr->schema.polling_topic_id, (on_msg_cb_func *)on_polling, polling_arg);
}

#pragma GCC diagnostic pop 

void stellar_module_manager_polling_active(struct stellar_module_manager *mod_mgr)
{
	mq_runtime_publish_message(local_mq_rt, mod_mgr->schema.polling_topic_id, NULL);
}

void stellar_module_manager_polling_dispatch(struct stellar_module_manager *mod_mgr)
{
	stellar_module_manager_polling_active(mod_mgr);
	mq_runtime_dispatch(local_mq_rt);
	mq_runtime_clean(local_mq_rt);
	return;
}
