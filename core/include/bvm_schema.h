#ifndef BVM_SCHEMA_H
#define BVM_SCHEMA_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_SCHEMA_MAX_PROPS 16u
#define BVM_SCHEMA_MAX_CONSTRAINTS 8u
#define BVM_SCHEMA_MAX_TERMS 4u

typedef enum bvm_json_type {
  BVM_JTYPE_ANY = 0,
  BVM_JTYPE_NULL = 1,
  BVM_JTYPE_BOOL = 2,
  BVM_JTYPE_INTEGER = 3,
  BVM_JTYPE_NUMBER = 4,
  BVM_JTYPE_STRING = 5,
  BVM_JTYPE_ARRAY = 6,
  BVM_JTYPE_OBJECT = 7
} bvm_json_type_t;

typedef struct bvm_schema_prop {
  char name[48];
  uint8_t type;
  uint8_t required;
  uint8_t has_min;
  uint8_t has_max;
  uint8_t has_min_len;
  uint8_t has_max_len;
  uint8_t array_item_type;
  uint8_t reserved;
  double min_val;
  double max_val;
  uint32_t min_len;
  uint32_t max_len;
  char enum_csv[128];
} bvm_schema_prop_t;

typedef struct bvm_linear_term {
  char field[32];
  double coeff;
} bvm_linear_term_t;

typedef struct bvm_linear_constraint {
  uint8_t term_count;
  uint8_t is_product;
  uint8_t reserved[6];
  bvm_linear_term_t terms[BVM_SCHEMA_MAX_TERMS];
  double max_value;
} bvm_linear_constraint_t;

typedef struct bvm_schema {
  uint8_t additional_properties_allowed;
  uint8_t prop_count;
  uint8_t constraint_count;
  uint8_t reserved;
  bvm_schema_prop_t props[BVM_SCHEMA_MAX_PROPS];
  bvm_linear_constraint_t constraints[BVM_SCHEMA_MAX_CONSTRAINTS];
} bvm_schema_t;

BVM_API void bvm_schema_init(bvm_schema_t* s, int additional_properties_allowed);

BVM_API int32_t bvm_schema_add_prop(bvm_schema_t* s, const bvm_schema_prop_t* prop);

BVM_API int32_t bvm_schema_add_linear(bvm_schema_t* s,
                                      const bvm_linear_constraint_t* constraint);

BVM_API int32_t bvm_schema_validate(const bvm_schema_t* s,
                                    const char* json, size_t json_len,
                                    char* out_err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* BVM_SCHEMA_H */
