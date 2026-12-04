/*
 * hs_out — 串口通道：下行每行一个 JSON 事件，上行纯文本命令（约定同 qc-firmware）
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

void    hs_out_init(void);          /* 装控制台驱动（UART 或 USB Serial/JTAG） */
int64_t hs_now_ms(void);            /* 开机至今毫秒 */

/* 发一行 {"ev":"<ev>","t":<ms>[,<body>]}。
 * fmt 产出 body（形如 "\"k\":1,\"s\":\"x\""），不需要 body 传 NULL。
 * 字符串值由调用方保证不含引号/反斜杠（本工程只放 MAC、hex、固定词）。 */
void hs_emit(const char *ev, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* 阻塞读一行命令（去掉行尾换行）；超长行丢弃并返回空串 */
void hs_read_line(char *buf, size_t cap);
