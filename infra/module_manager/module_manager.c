#include "module_manager_interna.h"

#include "stellar/module_manager.h"
#include "stellar/utils.h"
#include <dlfcn.h>
#include <stdbool.h>
#include <assert.h>
#include <string.h>


/*******************************************
 * module manager  API *
 *******************************************/

#include "toml/toml.h"

struct stellar_module_manager *stellar_module_manager_new(const char *module_spec_toml_path, int max_thread_num, struct mq_schema *mq_schema, struct logger *logger)
{
	
	struct stellar_module_manager *mod_mgr = CALLOC(struct stellar_module_manager, 1);
	mod_mgr->schema.max_thread_num=max_thread_num;
	mod_mgr->schema.mq_schema=mq_schema;
	mod_mgr->schema.logger=logger;
	if(module_spec_toml_path==NULL)return mod_mgr;
    FILE *fp = fopen(module_spec_toml_path, "r");
    if (fp == NULL)return mod_mgr;
    mod_mgr->module_spec_toml_path = strdup(module_spec_toml_path);

    int mod_num = 0;
	toml_table_t *conf = toml_parse_file(fp, NULL, 0);
    toml_array_t* mod_array = toml_array_in(conf, "module");

	if(mod_array==NULL)goto MODULE_SPEC_LOAD_END;

    mod_num = toml_array_nelem(mod_array);
    mod_mgr->module_specs = CALLOC(struct module_spec_load, mod_num);

    // TODO: store module specific in hash
    for (int i = 0; i < mod_num; i++) {
        toml_table_t* toml_mod = toml_table_at(mod_array, i);

        const char *path_raw = toml_raw_in(toml_mod, "path");
        const char *init_func_name_raw = toml_raw_in(toml_mod, "init");
        const char *exit_func_name_raw = toml_raw_in(toml_mod, "exit");
		const char *thread_init_func_name_raw = toml_raw_in(toml_mod, "thread_init");
		const char *thread_exit_func_name_raw = toml_raw_in(toml_mod, "thread_exit");

		toml_rtos(path_raw, &mod_mgr->module_specs[i].path);
		toml_rtos(init_func_name_raw, &mod_mgr->module_specs[i].instance_init_cb_name);
		toml_rtos(exit_func_name_raw, &mod_mgr->module_specs[i].instance_exit_cb_name);
		toml_rtos(thread_init_func_name_raw, &mod_mgr->module_specs[i].thread_init_cb_name);
		toml_rtos(thread_exit_func_name_raw, &mod_mgr->module_specs[i].thread_exit_cb_name);

        void* handle = dlopen(mod_mgr->module_specs[i].path, RTLD_NOW|RTLD_LAZY|RTLD_GLOBAL);
        if (!handle) {
            fprintf(stderr, "Error loading module %s: %s\n", mod_mgr->module_specs[i].path, dlerror());
            break;
        }
        if (mod_mgr->module_specs[i].instance_init_cb_name)
        {
            mod_mgr->module_specs[i].on_instance_init_cb =
                (module_on_instance_init_func *)dlsym(handle, mod_mgr->module_specs[i].instance_init_cb_name);
            if (mod_mgr->module_specs[i].on_instance_init_cb)
            {
                mod_mgr->module_specs[i].mod = mod_mgr->module_specs[i].on_instance_init_cb(mod_mgr);
                if (stellar_module_manager_get_module(mod_mgr, mod_mgr->module_specs[i].mod->name) == NULL)
                {
                    mod_mgr->module_specs[i].init_succ = true;
                }
                else
                {
                    fprintf(stderr, "Module %s already exists\n", mod_mgr->module_specs[i].mod->name);
                    if (mod_mgr->module_specs[i].on_instance_exit_cb)
                        mod_mgr->module_specs[i].on_instance_exit_cb(mod_mgr, mod_mgr->module_specs[i].mod);
                }
            }
            else
            {
                fprintf(stderr, "Could not load init function %s: %s\n", mod_mgr->module_specs[i].instance_init_cb_name, dlerror());
            }
        }
        if (mod_mgr->module_specs[i].instance_exit_cb_name)
        {
            mod_mgr->module_specs[i].on_instance_exit_cb =
                (module_on_instance_exit_func *)dlsym(handle, mod_mgr->module_specs[i].instance_exit_cb_name);
            if (!mod_mgr->module_specs[i].on_instance_exit_cb)
            {
                fprintf(stderr, "Could not load exit function %s: %s\n", mod_mgr->module_specs[i].instance_exit_cb_name, dlerror());
            }
        }

        if (mod_mgr->module_specs[i].thread_init_cb_name)
        {
            mod_mgr->module_specs[i].on_thread_init_cb =
                (module_on_thread_init_func *)dlsym(handle, mod_mgr->module_specs[i].thread_init_cb_name);
            if (!mod_mgr->module_specs[i].on_thread_init_cb)
            {
                fprintf(stderr, "Could not load init function %s: %s\n", mod_mgr->module_specs[i].thread_init_cb_name, dlerror());
            }
        }


        if (mod_mgr->module_specs[i].thread_exit_cb_name)
        {
            mod_mgr->module_specs[i].on_thread_exit_cb =
                (module_on_thread_exit_func *)dlsym(handle, mod_mgr->module_specs[i].thread_exit_cb_name);
            if (!mod_mgr->module_specs[i].on_thread_exit_cb)
            {
                fprintf(stderr, "Could not load exit function %s: %s\n", mod_mgr->module_specs[i].thread_exit_cb_name, dlerror());
            }
        }
		mod_mgr->load_module_num+=1;
    }

MODULE_SPEC_LOAD_END:

	assert(mod_mgr->load_module_num==mod_num);

	if(conf	)toml_free(conf);
	if(fp)fclose(fp);
	return mod_mgr;
}


void stellar_module_manager_free(struct stellar_module_manager *mod_mgr)
{
	if(mod_mgr==NULL)return;
	if(mod_mgr->module_spec_toml_path)FREE(mod_mgr->module_spec_toml_path);
    if (mod_mgr->module_specs)
    {
        for (int i = 0; i < mod_mgr->load_module_num; i++)
        {
            if (mod_mgr->module_specs[i].on_instance_exit_cb != NULL &&
                mod_mgr->module_specs[i].init_succ)
            {
                mod_mgr->module_specs[i].on_instance_exit_cb(mod_mgr, mod_mgr->module_specs[i].mod);
            }
			if(mod_mgr->module_specs[i].path)FREE(mod_mgr->module_specs[i].path);
			if(mod_mgr->module_specs[i].instance_init_cb_name)FREE(mod_mgr->module_specs[i].instance_init_cb_name);
			if(mod_mgr->module_specs[i].instance_exit_cb_name)FREE(mod_mgr->module_specs[i].instance_exit_cb_name);
			if(mod_mgr->module_specs[i].thread_init_cb_name)FREE(mod_mgr->module_specs[i].thread_init_cb_name);
			if(mod_mgr->module_specs[i].thread_exit_cb_name)FREE(mod_mgr->module_specs[i].thread_exit_cb_name);
        }
		FREE(mod_mgr->module_specs);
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

struct logger *stellar_module_manager_get_logger(struct stellar_module_manager *mod_mgr)
{
	if(mod_mgr==NULL)return NULL;
	return mod_mgr->schema.logger;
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

void stellar_module_manager_register_thread(struct stellar_module_manager* mod_mgr, int thread_id, struct mq_runtime *mq_rt)
{
	local_thread_id=thread_id;
	local_mq_rt=mq_rt;

	for(int i=0; i<mod_mgr->load_module_num; i++)
	{
		if(mod_mgr->module_specs[i].mod == NULL)break;
		if(mod_mgr->module_specs[i].on_thread_init_cb && mod_mgr->module_specs[i].init_succ)
		{
			mod_mgr->module_specs[i].on_thread_init_cb(mod_mgr, thread_id, mod_mgr->module_specs[i].mod);
		}
	}
	return;
}

void stellar_module_manager_unregister_thread(struct stellar_module_manager *mod_mgr, int thread_id)
{
	assert(local_thread_id==thread_id);
	for(int i=0; i<mod_mgr->load_module_num; i++)
	{
		if(mod_mgr->module_specs[i].mod == NULL)break;
		if(mod_mgr->module_specs[i].on_thread_exit_cb && mod_mgr->module_specs[i].init_succ)
		{
			mod_mgr->module_specs[i].on_thread_exit_cb(mod_mgr, thread_id, mod_mgr->module_specs[i].mod);
		}
	}
	local_thread_id=-1;
	local_mq_rt=NULL;
	return;
}

struct stellar_module *stellar_module_manager_get_module(struct stellar_module_manager *mod_mgr, const char *module_name)
{
	if(mod_mgr==NULL || module_name == NULL)return NULL;
	if (mod_mgr->module_specs)
	{
		for(int i=0; i<mod_mgr->load_module_num; i++)
		{
			if(mod_mgr->module_specs[i].mod == NULL)break;
			if(strcmp(mod_mgr->module_specs[i].mod->name, module_name)==0 && mod_mgr->module_specs[i].init_succ)
			{
				return mod_mgr->module_specs[i].mod;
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

/*******************************************
 * polling API *
 *******************************************/

 #define TOPIC_POLLING "polling"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
static void on_polling_dispatch(int topic_id __unused, 
									 void *msg __unused,  
									on_msg_cb_func* on_msg_cb, 
									 void *on_msg_cb_arg, 
									 void *dispatch_arg)
{
	struct stellar_module_manager *mod_mgr=(struct stellar_module_manager *)dispatch_arg;
	module_on_polling_func *polling = (module_on_polling_func *)on_msg_cb;
	polling(mod_mgr, on_msg_cb_arg);
}

int stellar_module_manager_polling_subscribe(struct stellar_module_manager	*mod_mgr,  module_on_polling_func on_polling, void *polling_arg)
{
	if(mod_mgr == NULL)return -1;
	mod_mgr->topic_polling_id=mq_schema_get_topic_id(stellar_module_manager_get_mq_schema(mod_mgr), TOPIC_POLLING);
	if(mod_mgr->topic_polling_id<0)
	{
		mod_mgr->topic_polling_id=mq_schema_create_topic(mod_mgr->schema.mq_schema, TOPIC_POLLING, on_polling_dispatch, mod_mgr, NULL, NULL);
	}
	return mq_schema_subscribe(mod_mgr->schema.mq_schema, mod_mgr->topic_polling_id, (on_msg_cb_func *)on_polling, polling_arg);
}

#pragma GCC diagnostic pop 

void stellar_module_manager_polling_active(struct stellar_module_manager *mod_mgr)
{
	if(mod_mgr == NULL)return;
	mq_runtime_publish_message(local_mq_rt, mod_mgr->topic_polling_id, NULL);
}


void stellar_polling_dispatch(struct stellar_module_manager *mod_mgr)
{
	if(mod_mgr==NULL)return;
	stellar_module_manager_polling_active(mod_mgr);
	mq_runtime_dispatch(local_mq_rt);
	return;
}