#ifndef BVM_SIEM_H
#define BVM_SIEM_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_SIEM_QUEUE_CAP 64u

typedef struct bvm_siem_event {
  uint64_t timestamp_epoch;
  uint8_t severity;
  uint8_t verdict;
  uint8_t reserved[6];
  char tenant[48];
  char event_id[48];
  char rule[64];
  char tool[48];
  char message[256];
} bvm_siem_event_t;

typedef struct bvm_siem_queue bvm_siem_queue_t;

BVM_API int32_t bvm_siem_format_cef_rfc5424(const bvm_siem_event_t* ev,
                                            char* out, size_t out_cap,
                                            size_t* out_len);

BVM_API int32_t bvm_siem_format_otlp_json(const bvm_siem_event_t* ev,
                                          char* out, size_t out_cap,
                                          size_t* out_len);

BVM_API int32_t bvm_siem_sign_webhook(const uint8_t secret[32],
                                      const char* body, size_t body_len,
                                      char out_header[80]);

BVM_API bvm_siem_queue_t* bvm_siem_queue_create(void);
BVM_API void bvm_siem_queue_destroy(bvm_siem_queue_t* q);
BVM_API int32_t bvm_siem_queue_push(bvm_siem_queue_t* q, const bvm_siem_event_t* ev);
BVM_API int32_t bvm_siem_queue_pop(bvm_siem_queue_t* q, bvm_siem_event_t* out);
BVM_API uint64_t bvm_siem_queue_dropped(const bvm_siem_queue_t* q);

#ifdef __cplusplus
}
#endif

#endif /* BVM_SIEM_H */
