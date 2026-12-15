#ifndef __RSWITCH_QINQ_UAPI_H
#define __RSWITCH_QINQ_UAPI_H
#define RS_QINQ_TPID_DEFAULT 0x88A8u
#define RS_QINQ_TPID_9100    0x9100u
#define RS_QINQ_TPID_9200    0x9200u
#define RS_MAX_QINQ_XLATES   8192
struct rs_qinq_tpid_cfg { __u16 outer_tpid; __u16 reserved; };
enum rs_qinq_xlate_dir { RS_QINQ_XLATE_INGRESS = 0, RS_QINQ_XLATE_EGRESS = 1 };
enum rs_qinq_xlate_kind { RS_QINQ_XLATE_C = 0 };
struct rs_qinq_xlate_key { __u32 ifindex; __u16 vid; __u8 dir; __u8 kind; };
struct rs_qinq_xlate_val { __u16 new_vid; __u16 reserved; };
#endif
