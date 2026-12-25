#ifndef BVM_IFC_H
#define BVM_IFC_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_conf_level {
  BVM_CONF_PUBLIC = 0,
  BVM_CONF_INTERNAL = 1,
  BVM_CONF_CONFIDENTIAL = 2,
  BVM_CONF_SECRET = 3
} bvm_conf_level_t;

#define BVM_TAINT_UNTRUSTED_EXT (1u << 8)
#define BVM_TAINT_LEVEL_MASK 0xffu

typedef enum bvm_sink_kind {
  BVM_SINK_SHELL = 0,
  BVM_SINK_SQL = 1,
  BVM_SINK_HTTP_OUT = 2,
  BVM_SINK_FS_WRITE = 3,
  BVM_SINK_FIN_TX = 4
} bvm_sink_kind_t;

typedef struct bvm_ifc_engine bvm_ifc_engine_t;

BVM_API bvm_ifc_engine_t* bvm_ifc_create(const uint8_t declass_pk[32]);
BVM_API void bvm_ifc_destroy(bvm_ifc_engine_t* eng);

BVM_API int32_t bvm_ifc_label_node(bvm_ifc_engine_t* eng, uint64_t node_id,
                                   uint32_t label, const char* tag);

BVM_API int32_t bvm_ifc_add_edge(bvm_ifc_engine_t* eng, uint64_t src_id,
                                 uint64_t dst_id);

BVM_API int32_t bvm_ifc_effective_label(const bvm_ifc_engine_t* eng,
                                        uint64_t node_id, uint32_t* out_label);

BVM_API int32_t bvm_ifc_declassify(bvm_ifc_engine_t* eng, uint64_t node_id,
                                   uint32_t new_label, const uint8_t sig[64]);

BVM_API int32_t bvm_ifc_check_sink(const bvm_ifc_engine_t* eng,
                                   uint64_t node_id, uint32_t sink_kind,
                                   uint32_t max_allowed_conf,
                                   int allow_untrusted);

#ifdef __cplusplus
}
#endif

#endif /* BVM_IFC_H */
